package io.github.begdebekir.burp.writeproof;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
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
    static final String NAME = "WriteProof";

    private MontoyaApi api;
    private ExecutorService pool;
    private ResultsTable table;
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

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "writeproof", 4);
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(NAME, ui);
        });
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        api.extension().registerUnloadingHandler(() -> {
            if (table != null) table.saveNow();
            if (pool != null) pool.shutdownNow();
        });
        api.logging().logToOutput(NAME + " loaded — right-click a POST/PUT/PATCH/DELETE request and choose "
                + "\"WriteProof: test this write\" after setting an attacker identity in the WriteProof tab.");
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

        JButton save = Ui.button("Save settings", e -> saveSettings());

        JPanel left = Ui.stack(
                Ui.titled("Attacker identities (headers; [name] lines for several)", Ui.scroll(identities)));
        JPanel right = Ui.stack(
                Ui.field("Read-back URL / path (optional): ", readBackOverride),
                Ui.field("Headers removed for the no-credentials test: ", unauthStrip),
                Ui.field("Delay between requests (ms): ", delayMs),
                Ui.row(testUnauth, restoreAfter),
                Ui.row(reportIssues, autoConfirmDeletes),
                Ui.row(save, stats));
        JPanel config = new JPanel(new GridLayout(1, 2, 8, 0));
        config.add(left);
        config.add(right);

        table = new ResultsTable(api,
                new String[]{"#", "Method", "URL", "Identity", "Response", "Read-back", "Verdict"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class, String.class, String.class});
        table.persistIn("table");
        table.setReportTitle("WriteProof — state-changing access control");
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

    private void saveSettings() {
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

    private void pause() {
        int d = (Integer) delayMs.getValue();
        if (d > 0) Workers.sleep(d);
    }

    private HttpRequestResponse ownerGet(HttpRequest readBack) {
        HttpRequestResponse rr = Net.send(api, readBack);
        pause();
        return rr;
    }

    /** Test one write request against every configured identity. Runs on the worker pool. */
    void test(HttpRequestResponse base) {
        try {
            HttpRequest owner = base.request();
            String method = owner.method().toUpperCase(Locale.ROOT);
            boolean isDelete = method.equals("DELETE");
            if (isDelete && !autoConfirmDeletes.isSelected()) {
                log("skipped DELETE " + owner.url() + " — tick \"I allow DELETE tests to remove test data\" to run it.");
                addRow(owner, "—", base, null, Verdict.UNVERIFIABLE, Verdict.UNVERIFIABLE.label + " · DELETE not confirmed", null);
                return;
            }
            List<Identity> ids = identities();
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
                HttpRequest w = ReadBack.mark(owner, f, a);
                HttpRequestResponse wr = Net.send(api, w);
                pause();
                HttpRequest rb = ReadBack.readBack(owner, readBackOverride.getText(), locationOf(wr));
                if (rb == null) { why = "could not determine a read-back request"; break; }
                HttpRequestResponse rr = ownerGet(rb);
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
                HttpRequest attackerWrite = id.unauth ? Identity.stripAuth(write, unauthStrip.getText()) : id.apply(write);
                HttpRequestResponse aw = Net.send(api, attackerWrite);
                pause();
                HttpRequest rb = ReadBack.readBack(owner, readBackOverride.getText(), locationOf(aw));
                HttpRequestResponse ar = rb == null ? null : ownerGet(rb);
                boolean applied = ar != null && ReadBack.contains(Net.body(ar), b);
                boolean ok2xx = Net.status(aw) >= 200 && Net.status(aw) < 300;
                Verdict v;
                if (applied) v = ok2xx ? Verdict.APPLIED : Verdict.APPLIED_DESPITE_ERROR;
                else v = ok2xx ? Verdict.NOT_APPLIED_BUT_2XX : Verdict.NOT_APPLIED;
                restore(owner, field);
                recordResult(owner, base, id, v, field.name(), controlWrite, controlRead, aw, ar);
            }
        } catch (Throwable t) {
            log("error testing " + base.request().url() + ": " + t);
            api.logging().logToError(sw(t));
        }
    }

    private void testDelete(HttpRequestResponse base, HttpRequest owner, List<Identity> ids) {
        HttpRequest rb = ReadBack.readBack(owner, readBackOverride.getText(), null);
        if (rb == null) { addRow(owner, "—", base, null, Verdict.UNVERIFIABLE, Verdict.UNVERIFIABLE.label + " · no read-back for DELETE", null); return; }
        HttpRequestResponse before = ownerGet(rb);
        boolean existed = before != null && Net.status(before) >= 200 && Net.status(before) < 300;
        if (!existed) { addRow(owner, "—", base, null, Verdict.UNVERIFIABLE, Verdict.UNVERIFIABLE.label + " · resource not readable before the test (status "
                + Net.status(before) + ")", before); return; }
        for (Identity id : ids) {
            HttpRequest del = id.unauth ? Identity.stripAuth(owner, unauthStrip.getText()) : id.apply(owner);
            HttpRequestResponse dr = Net.send(api, del);
            pause();
            HttpRequestResponse after = ownerGet(rb);
            boolean gone = after == null || Net.status(after) == 404 || Net.status(after) == 410
                    || (existed && Net.status(after) >= 400);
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
            if (reportIssues.isSelected()) report(base, id, v, attackerWrite, attackerRead);
        }
        Ui.later(() -> stats.setText("Tested: " + counter.get() + " | Confirmed: " + findings.get()));
    }

    private void addRow(HttpRequest owner, String identity, HttpRequestResponse responseRr,
                        LinkedHashMap<String, HttpRequestResponse> msgs, Verdict v, String verdictCell,
                        HttpRequestResponse readBackRr) {
        Color color = v == Verdict.APPLIED || v == Verdict.APPLIED_DESPITE_ERROR ? ResultsTable.RED
                : v == Verdict.NOT_APPLIED_BUT_2XX ? ResultsTable.YELLOW : null;
        LinkedHashMap<String, HttpRequestResponse> m = msgs != null ? msgs : new LinkedHashMap<>();
        if (msgs == null) {
            if (responseRr != null) m.put("Owner request", responseRr);
            if (readBackRr != null) m.put("Read-back", readBackRr);
        }
        table.add(new Object[]{
                counter.incrementAndGet(), owner.method(), owner.url(), identity,
                responseRr == null ? "—" : Net.status(responseRr) + " / " + Net.length(responseRr),
                readBackRr == null ? "—" : Net.status(readBackRr) + " / " + Net.length(readBackRr),
                verdictCell}, color, m);
    }

    private void restore(HttpRequest owner, ReadBack.Field field) {
        if (!restoreAfter.isSelected() || field == null || field.original() == null) return;
        try {
            Net.send(api, ReadBack.mark(owner, field, field.original()));
            pause();
        } catch (RuntimeException ignored) {
            // best effort
        }
    }

    private String locationOf(HttpRequestResponse rr) {
        if (rr == null || !rr.hasResponse() || !rr.response().hasHeader("Location")) return null;
        return rr.response().headerValue("Location");
    }

    List<Identity> identities() {
        List<Identity> ids = new ArrayList<>(Identity.parse(identities.getText()));
        if (testUnauth.isSelected()) ids.add(Identity.anonymous(unauthStrip.getText()));
        return ids;
    }

    private void report(HttpRequestResponse base, Identity id, Verdict v, HttpRequestResponse aw, HttpRequestResponse ar) {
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
        try {
            api.siteMap().add(Issues.issue(
                    "Broken access control on a state-changing request (WriteProof)",
                    detail,
                    "Enforce authorization on the server for every state-changing request, based on the authenticated "
                        + "user and the object being modified. Decide access before applying the change, and deny by default.",
                    "Broken access control on writes lets users modify or delete data they do not own (IDOR / BOLA) or "
                        + "perform actions reserved for other roles. The response status is not a reliable signal: a server "
                        + "can answer with an error while still applying the change.",
                    base, AuditIssueSeverity.HIGH, AuditIssueConfidence.FIRM,
                    base, aw, ar));
        } catch (Exception e) {
            // Community edition: issues are unavailable; the table still shows the result.
        }
    }

    private void log(String s) { api.logging().logToOutput(NAME + ": " + s); }

    private static String sw(Throwable t) {
        java.io.StringWriter w = new java.io.StringWriter();
        t.printStackTrace(new java.io.PrintWriter(w));
        return w.toString();
    }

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
                for (HttpRequestResponse rr : writes) {
                    Workers.run(api, pool, () -> {
                        HttpRequestResponse b = Net.ok(rr) ? rr : Net.send(api, rr.request());
                        if (b != null) test(b);
                    });
                }
            });
            JMenuItem pin = new JMenuItem("WriteProof: use this as the read-back (GET)");
            pin.setEnabled(sel.size() == 1 && sel.get(0) != null);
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
