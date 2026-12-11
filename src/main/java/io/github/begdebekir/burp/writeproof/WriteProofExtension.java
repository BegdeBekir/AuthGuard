package io.github.begdebekir.burp.writeproof;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.ActiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.begdebekir.burp.common.Issues;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;

import javax.swing.*;
import java.awt.*;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * WriteProof — access-control testing for state-changing requests, decided by reading the resource back.
 *
 * <p>For a chosen POST/PUT/PATCH/DELETE request WriteProof first proves, with the owner's own credentials, that a
 * marker written into the body is visible when the resource is read back (the control). It then replays the write
 * with each attacker identity and reads the resource back as the owner. The verdict comes from whether the resource
 * actually changed — so a write that is applied while the server answers "403 Forbidden" is reported
 * ({@link Verdict#APPLIED_DESPITE_ERROR}), and a write that is rejected while the server answers "200 OK" is not
 * ({@link Verdict#NOT_APPLIED_BUT_2XX}). Both are mistakes a tool that only compares responses makes.</p>
 */
public class WriteProofExtension implements BurpExtension {
    /** Shown in Burp's Extensions list and the BApp Store; the tab keeps the short name. */
    static final String NAME = "WriteProof \u2013 Write-Access Control Tester";
    static final String TAB = "WriteProof";

    /**
     * Every setting the engine needs, read from the Swing components on the event thread only. Tests run on worker or
     * scanner threads and receive this immutable snapshot, so no Swing component is ever read off the EDT.
     */
    record Settings(String identities, String readBack, String strip, boolean unauth, boolean deletesAllowed,
                    boolean reportIssues, boolean restore, int delayMs) {
        static final Settings DEFAULTS = new Settings("", "", "Cookie, Authorization", false, false, true, true, 0);

        List<Identity> ids() {
            List<Identity> ids = new ArrayList<>(Identity.parse(identities));
            if (unauth) ids.add(Identity.anonymous(strip));
            return ids;
        }
    }

    /** Latest snapshot, refreshed on the EDT whenever a setting changes; read by the active scan check. */
    private volatile Settings current = Settings.DEFAULTS;

    private MontoyaApi api;
    private ExecutorService pool;
    private volatile ResultsTable table;
    private final AtomicInteger counter = new AtomicInteger();
    private final AtomicInteger findings = new AtomicInteger();

    private JTextArea identities;
    private JTextField unauthStrip;
    private JTextField readBackOverride;
    private JCheckBox testUnauth;
    private JCheckBox autoConfirmDeletes;
    private JCheckBox reportIssues;
    private JCheckBox restoreAfter;
    private JSpinner delayMs;
    private JLabel stats;
    private JLabel problem;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "writeproof", 4);
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(TAB, ui);
        });
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        api.scanner().registerActiveScanCheck(new Active(), ScanCheckType.PER_REQUEST);
        api.extension().registerUnloadingHandler(() -> {
            if (table != null) table.saveNow();
            if (pool != null) pool.shutdownNow();
        });
        api.logging().logToOutput(NAME + " loaded — right-click a POST/PUT/PATCH/DELETE request and choose "
                + "\"WriteProof: test this write\" after setting an attacker identity in the WriteProof tab. "
                + "Once an identity is set, active scans also run WriteProof on POST/PUT/PATCH requests (never DELETE).");
    }

    // ------------------------------------------------------------------ UI

    private JComponent buildUi() {
        Font mono = Ui.mono(api);
        identities = Ui.area(6, Ui.pref(api, "wp.ids",
                "# Headers of the ATTACKER identity that replaces the owner's (one block per identity).\n"
                        + "# Cookie: session=ATTACKER_SESSION\n"
                        + "# Authorization: Bearer ATTACKER_TOKEN\n"
                        + "# Several attackers? start each with a [name] line and optional rewrite rules:\n"
                        + "# [other-tenant]\n# Cookie: session=TENANT_B\n# tenant_id=1 => tenant_id=2\n"), mono);
        readBackOverride = new JTextField(Ui.pref(api, "wp.readback", ""), 40);
        readBackOverride.setToolTipText("Optional: the URL or absolute path WriteProof should GET to read the resource back. "
                + "Leave blank to derive it from the write (same path for PUT/PATCH/DELETE, the collection or Location for POST).");
        unauthStrip = new JTextField(Ui.pref(api, "wp.strip", "Cookie, Authorization, X-Api-Key, X-Auth-Token, X-Access-Token"), 40);
        testUnauth = new JCheckBox("Also test with no credentials", Ui.prefBool(api, "wp.unauth", true));
        restoreAfter = new JCheckBox("Restore the original value afterwards", Ui.prefBool(api, "wp.restore", true));
        reportIssues = new JCheckBox("Report confirmed findings as Burp issues", Ui.prefBool(api, "wp.issues", true));
        autoConfirmDeletes = new JCheckBox("I allow DELETE tests to remove test data", Ui.prefBool(api, "wp.delok", false));
        delayMs = new JSpinner(new SpinnerNumberModel(parseInt(Ui.pref(api, "wp.delay", "0"), 0), 0, 10000, 50));
        stats = new JLabel("Tested: 0 | Confirmed: 0");
        problem = Ui.plainLabel(" ");
        problem.setForeground(new Color(0xC0, 0x30, 0x30));

        JButton save = Ui.button("Save settings", e -> saveSettings());
        Runnable refresh = () -> { current = settings(); showProblems(); };
        javax.swing.event.DocumentListener dl = new javax.swing.event.DocumentListener() {
            @Override public void insertUpdate(javax.swing.event.DocumentEvent e) { refresh.run(); }
            @Override public void removeUpdate(javax.swing.event.DocumentEvent e) { refresh.run(); }
            @Override public void changedUpdate(javax.swing.event.DocumentEvent e) { refresh.run(); }
        };
        identities.getDocument().addDocumentListener(dl);
        readBackOverride.getDocument().addDocumentListener(dl);
        unauthStrip.getDocument().addDocumentListener(dl);
        for (JCheckBox b : new JCheckBox[]{testUnauth, restoreAfter, reportIssues, autoConfirmDeletes})
            b.addItemListener(e -> refresh.run());
        delayMs.addChangeListener(e -> refresh.run());
        current = settings();
        showProblems();

        JPanel left = Ui.stack(
                Ui.titled("Attacker identities (headers; [name] lines for several)", Ui.scroll(identities)));
        JPanel right = Ui.stack(
                Ui.field("Read-back URL / path (optional): ", readBackOverride),
                Ui.field("Headers removed for the no-credentials test: ", unauthStrip),
                Ui.field("Delay between requests (ms): ", delayMs),
                Ui.row(testUnauth, restoreAfter),
                Ui.row(reportIssues, autoConfirmDeletes),
                Ui.row(save, stats),
                problem);
        JPanel config = new JPanel(new GridLayout(1, 2, 8, 0));
        config.add(left);
        config.add(right);

        table = new ResultsTable(api,
                new String[]{"#", "Method", "URL", "Identity", "Response", "Read-back", "Verdict"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class, String.class, String.class});
        table.persistIn("table");
        table.setReportTitle("WriteProof — write-access control");
        table.setColumnWidths(45, 70, 440, 120, 90, 110, 200);

        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.header("WriteProof — state-changing access control, verified by read-back",
                "Replays a write with an attacker identity and reads the resource back as the owner. "
                        + "<b>APPLIED</b> / <b>APPLIED DESPITE ERROR</b> = the attacker changed the resource; "
                        + "<b>NOT APPLIED</b> = it did not change."), BorderLayout.NORTH);
        top.add(config, BorderLayout.CENTER);

        JPanel root = new JPanel(new BorderLayout());
        root.add(top, BorderLayout.NORTH);
        root.add(table, BorderLayout.CENTER);
        return root;
    }

    /** Reads every setting from the Swing components. Must be called on the EDT. */
    private Settings settings() {
        return new Settings(identities.getText(), readBackOverride.getText(), unauthStrip.getText(),
                testUnauth.isSelected(), autoConfirmDeletes.isSelected(), reportIssues.isSelected(),
                restoreAfter.isSelected(), (Integer) delayMs.getValue());
    }

    /** Shows invalid rewrite rules under the settings. Must be called on the EDT. */
    private void showProblems() {
        List<String> bad = Identity.invalidRules(identities.getText());
        problem.setText(bad.isEmpty() ? " " : "Invalid rewrite rule (it will be skipped): " + String.join("; ", bad));
    }

    private void saveSettings() {
        showProblems();
        Ui.savePref(api, "wp.ids", identities.getText());
        Ui.savePref(api, "wp.readback", readBackOverride.getText());
        Ui.savePref(api, "wp.strip", unauthStrip.getText());
        Ui.savePrefBool(api, "wp.unauth", testUnauth.isSelected());
        Ui.savePrefBool(api, "wp.restore", restoreAfter.isSelected());
        Ui.savePrefBool(api, "wp.issues", reportIssues.isSelected());
        Ui.savePrefBool(api, "wp.delok", autoConfirmDeletes.isSelected());
        Ui.savePref(api, "wp.delay", String.valueOf(delayMs.getValue()));
    }

    private static int parseInt(String s, int def) {
        try { return Integer.parseInt(s.trim()); } catch (RuntimeException e) { return def; }
    }

    // ------------------------------------------------------------------ engine

    /**
     * One test of one write request. Holds the settings snapshot and the {@link Http} to send with (Burp's scanner
     * connection for active scans, {@code api.http()} for the context-menu action); collects the issues it confirms.
     */
    private final class Run {
        final Settings s;
        final Http http;
        final List<AuditIssue> issues = new ArrayList<>();

        Run(Settings s, Http http) {
            this.s = s;
            this.http = http;
        }

        HttpRequestResponse send(HttpRequest req) {
            HttpRequestResponse rr = Net.send(http, req);
            if (s.delayMs() > 0) Workers.sleep(s.delayMs());
            return rr;
        }

        /** Tests one write request against every configured identity. Runs on a worker or scanner thread. */
        void test(HttpRequestResponse base) {
            HttpRequest owner = base.request();
            try {
                String method = owner.method().toUpperCase(Locale.ROOT);
                boolean isDelete = method.equals("DELETE");
                if (isDelete && !s.deletesAllowed()) {
                    log("skipped DELETE " + owner.url() + " — tick \"I allow DELETE tests to remove test data\" to run it.");
                    addRow(owner, "—", base, null, Verdict.UNVERIFIABLE, Verdict.UNVERIFIABLE.label + " · DELETE not confirmed", null);
                    return;
                }
                List<Identity> ids = s.ids();
                for (String bad : Identity.invalidRules(s.identities()))
                    api.logging().logToError(TAB + ": invalid rewrite rule skipped while testing " + owner.url() + ": " + bad);
                if (ids.isEmpty()) {
                    log("no attacker identity configured — add one in the WriteProof tab.");
                    return;
                }

                if (isDelete) { testDelete(base, owner, ids); return; }

                // Pick a markable field whose marker is visible in the read-back (the control).
                List<ReadBack.Field> fields = ReadBack.fields(owner);
                ReadBack.Field field = null;
                HttpRequestResponse controlWrite = null, controlRead = null;
                String why = "no writable text field in the body to mark";
                for (ReadBack.Field f : fields) {
                    String a = ReadBack.marker();
                    HttpRequestResponse wr = send(ReadBack.mark(owner, f, a));
                    HttpRequest rb = ReadBack.readBack(owner, s.readBack(), locationOf(wr));
                    if (rb == null) { why = "could not determine a read-back request"; break; }
                    HttpRequestResponse rr = send(rb);
                    if (rr != null && ReadBack.contains(Net.body(rr), a)) {
                        field = f; controlWrite = wr; controlRead = rr;
                        break;
                    }
                    why = "the owner's own write of a marker was not visible when the resource was read back "
                            + "(field \"" + f.name() + "\") — WriteProof cannot verify this endpoint";
                }
                if (field == null) {
                    addRow(owner, "—", base, null, Verdict.UNVERIFIABLE, Verdict.UNVERIFIABLE.label + " · " + why, controlRead);
                    return;
                }

                // Restore the owner's original value before attacker tests so each starts from a known state.
                restore(owner, field);

                for (Identity id : ids) {
                    String b = ReadBack.marker();
                    HttpRequest write = ReadBack.mark(owner, field, b);
                    HttpRequest attackerWrite = id.unauth ? Identity.stripAuth(write, s.strip()) : id.apply(write);
                    HttpRequestResponse aw = send(attackerWrite);
                    HttpRequest rb = ReadBack.readBack(owner, s.readBack(), locationOf(aw));
                    HttpRequestResponse ar = rb == null ? null : send(rb);
                    boolean applied = ar != null && ReadBack.contains(Net.body(ar), b);
                    boolean ok2xx = Net.status(aw) >= 200 && Net.status(aw) < 300;
                    Verdict v;
                    if (applied) v = ok2xx ? Verdict.APPLIED : Verdict.APPLIED_DESPITE_ERROR;
                    else v = ok2xx ? Verdict.NOT_APPLIED_BUT_2XX : Verdict.NOT_APPLIED;
                    restore(owner, field);
                    recordResult(owner, base, id, v, field.name(), controlWrite, controlRead, aw, ar);
                }
            } catch (RuntimeException t) {
                api.logging().logToError(NAME + ": error testing " + owner.method() + " " + owner.url() + ": " + t, t);
            }
        }

        private void testDelete(HttpRequestResponse base, HttpRequest owner, List<Identity> ids) {
            HttpRequest rb = ReadBack.readBack(owner, s.readBack(), null);
            if (rb == null) { addRow(owner, "—", base, null, Verdict.UNVERIFIABLE, Verdict.UNVERIFIABLE.label + " · no read-back for DELETE", null); return; }
            HttpRequestResponse before = send(rb);
            boolean existed = before != null && Net.status(before) >= 200 && Net.status(before) < 300;
            if (!existed) { addRow(owner, "—", base, null, Verdict.UNVERIFIABLE, Verdict.UNVERIFIABLE.label + " · resource not readable before the test (status "
                    + Net.status(before) + ")", before); return; }
            for (Identity id : ids) {
                HttpRequest del = id.unauth ? Identity.stripAuth(owner, s.strip()) : id.apply(owner);
                HttpRequestResponse dr = send(del);
                HttpRequestResponse after = send(rb);
                boolean gone = after == null || Net.status(after) == 404 || Net.status(after) == 410
                        || Net.status(after) >= 400;
                boolean ok2xx = Net.status(dr) >= 200 && Net.status(dr) < 300;
                Verdict v = gone ? (ok2xx ? Verdict.APPLIED : Verdict.APPLIED_DESPITE_ERROR)
                                 : (ok2xx ? Verdict.NOT_APPLIED_BUT_2XX : Verdict.NOT_APPLIED);
                recordResult(owner, base, id, v, "(delete)", before, before, dr, after);
            }
        }

        private void recordResult(HttpRequest owner, HttpRequestResponse base, Identity id, Verdict v, String field,
                                  HttpRequestResponse controlWrite, HttpRequestResponse controlRead,
                                  HttpRequestResponse attackerWrite, HttpRequestResponse attackerRead) {
            LinkedHashMap<String, HttpRequestResponse> msgs = new LinkedHashMap<>();
            msgs.put("Owner request", base);
            if (controlWrite != null) msgs.put("Control: owner write", controlWrite);
            if (controlRead != null) msgs.put("Control: owner read-back", controlRead);
            if (attackerWrite != null) msgs.put("Attacker write: " + id.name, attackerWrite);
            if (attackerRead != null) msgs.put("Owner read-back after: " + id.name, attackerRead);
            addRow(owner, id.name, attackerWrite == null ? base : attackerWrite, msgs, v,
                    v.label + (field == null ? "" : " · field " + field), controlRead);
            if (v.isFinding()) {
                findings.incrementAndGet();
                issues.add(issue(base, id, v, attackerWrite, attackerRead));
            }
            Ui.later(() -> { if (stats != null) stats.setText("Tested: " + counter.get() + " | Confirmed: " + findings.get()); });
        }

        private void restore(HttpRequest owner, ReadBack.Field field) {
            if (!s.restore() || field == null || field.original() == null) return;
            try {
                send(ReadBack.mark(owner, field, field.original()));
            } catch (RuntimeException e) {
                api.logging().logToError(NAME + ": could not restore field \"" + field.name() + "\" of " + owner.url()
                        + " to its original value: " + e, e);
            }
        }
    }

    /** Context-menu action: runs on the worker pool with settings captured on the EDT. */
    void testFromMenu(HttpRequestResponse base, Settings s) {
        Run run = new Run(s, api.http());
        run.test(base);
        if (!s.reportIssues()) return;
        for (AuditIssue i : run.issues) {
            try {
                // A manual test is not a scanner task, so its confirmed findings are added to the site map.
                api.siteMap().add(i);
            } catch (RuntimeException e) {
                api.logging().logToError(NAME + ": could not add the issue to the site map (Burp issues need "
                        + "Burp Suite Professional; the result is still in the WriteProof table): " + e);
            }
        }
    }

    /**
     * Active scan check (Burp Suite Professional): when an attacker identity is configured, Burp's scanner runs
     * WriteProof on POST / PUT / PATCH requests it audits and Burp manages scheduling, de-duplication and the issue
     * lifecycle. DELETE requests are never tested by the scanner.
     */
    private final class Active implements ActiveScanCheck {
        @Override public String checkName() { return "WriteProof write-access control"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse base, AuditInsertionPoint ip, Http http) {
            Settings s = current;
            if (base == null || base.request() == null || !scannable(base.request()) || s.ids().isEmpty())
                return AuditResult.auditResult();
            Run run = new Run(s, http);
            run.test(base);
            return AuditResult.auditResult(run.issues);
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue existing, AuditIssue newIssue) {
            return Issues.consolidate(existing, newIssue);
        }
    }

    static boolean scannable(HttpRequest req) {
        String m = req.method().toUpperCase(Locale.ROOT);
        return m.equals("POST") || m.equals("PUT") || m.equals("PATCH");
    }

    private void addRow(HttpRequest owner, String identity, HttpRequestResponse responseRr,
                        LinkedHashMap<String, HttpRequestResponse> msgs, Verdict v, String verdictCell,
                        HttpRequestResponse readBackRr) {
        ResultsTable t = table;
        if (t == null) return; // the tab is still being built
        Color color = v == Verdict.APPLIED || v == Verdict.APPLIED_DESPITE_ERROR ? ResultsTable.RED
                : v == Verdict.NOT_APPLIED_BUT_2XX ? ResultsTable.YELLOW : null;
        LinkedHashMap<String, HttpRequestResponse> m = msgs != null ? msgs : new LinkedHashMap<>();
        if (msgs == null) {
            if (responseRr != null) m.put("Owner request", responseRr);
            if (readBackRr != null) m.put("Read-back", readBackRr);
        }
        t.add(new Object[]{
                counter.incrementAndGet(), owner.method(), owner.url(), identity,
                responseRr == null ? "—" : Net.status(responseRr) + " / " + Net.length(responseRr),
                readBackRr == null ? "—" : Net.status(readBackRr) + " / " + Net.length(readBackRr),
                verdictCell}, color, m);
    }

    private static String locationOf(HttpRequestResponse rr) {
        if (rr == null || !rr.hasResponse() || !rr.response().hasHeader("Location")) return null;
        return rr.response().headerValue("Location");
    }

    private AuditIssue issue(HttpRequestResponse base, Identity id, Verdict v, HttpRequestResponse aw, HttpRequestResponse ar) {
        String who = id.unauth ? "with <b>no credentials</b>" : "as the identity <b>" + Text.html(id.name) + "</b>";
        String headline = v == Verdict.APPLIED_DESPITE_ERROR
                ? "The write was <b>applied although the server returned an error / login response</b> (status "
                    + (aw == null ? "?" : Net.status(aw)) + "). A tool that only reads the response would miss this."
                : "The write was <b>applied</b> by a user who should not be able to perform it.";
        String detail = "The state-changing request <b>" + Text.html(base.request().method() + " " + base.request().url())
                + "</b> was replayed " + who + ". Reading the resource back as the owner afterwards showed that the "
                + "change had taken effect, which proves the server did not enforce authorization on this write.<br><br>"
                + headline + "<br><br>WriteProof confirmed this by writing a unique marker and reading it back; the "
                + "evidence requests are attached.";
        return Issues.issue(
                "Broken access control on a state-changing request (WriteProof)",
                detail,
                "Enforce authorization on the server for every state-changing request, based on the authenticated "
                    + "user and the object being modified. Decide access before applying the change, and deny by default.",
                "Broken access control on writes lets users modify or delete data they do not own (IDOR / BOLA) or "
                    + "perform actions reserved for other roles. The response status is not a reliable signal: a server "
                    + "can answer with an error while still applying the change.",
                base, AuditIssueSeverity.HIGH, AuditIssueConfidence.FIRM,
                base, aw, ar);
    }

    private void log(String s) { api.logging().logToOutput(TAB + ": " + s); }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            List<HttpRequestResponse> writes = new ArrayList<>();
            for (HttpRequestResponse rr : sel) if (rr != null && isWrite(rr.request())) writes.add(rr);
            if (writes.isEmpty()) return List.of();
            JMenuItem item = new JMenuItem("WriteProof: test this write (" + writes.size() + ")");
            item.addActionListener(e -> {
                // Runs on the EDT: capture every setting here, the worker threads never touch Swing components.
                Settings s = identities == null ? current : settings();
                for (HttpRequestResponse rr : writes) {
                    Workers.run(api, pool, () -> {
                        HttpRequestResponse b = Net.ok(rr) ? rr : Net.send(api, rr.request());
                        if (b == null) {
                            api.logging().logToError(TAB + ": could not fetch a baseline for " + rr.request().url());
                            return;
                        }
                        testFromMenu(b, s);
                    });
                }
            });
            JMenuItem pin = new JMenuItem("WriteProof: use this as the read-back (GET)");
            pin.setEnabled(sel.size() == 1 && sel.get(0) != null && readBackOverride != null);
            pin.addActionListener(e -> {
                readBackOverride.setText(sel.get(0).request().url());
                saveSettings();
                log("read-back pinned to " + sel.get(0).request().url());
            });
            return List.of(item, pin);
        }
    }

    static boolean isWrite(HttpRequest req) {
        switch (req.method().toUpperCase(Locale.ROOT)) {
            case "POST": case "PUT": case "PATCH": case "DELETE": return true;
            default: return false;
        }
    }
}
