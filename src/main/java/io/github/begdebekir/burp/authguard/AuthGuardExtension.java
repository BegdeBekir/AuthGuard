package io.github.begdebekir.burp.authguard;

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
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * AuthGuard — automated broken access control / IDOR detection.
 * Every in-scope request seen by the Proxy is replayed with a low-privilege
 * identity and without any identity, and the responses are compared.
 */
public class AuthGuardExtension implements BurpExtension {
    static final String NAME = "AuthGuard";

    private MontoyaApi api;
    private ExecutorService pool;
    private ResultsTable table;
    private final Set<String> seen = ConcurrentHashMap.newKeySet();
    private final AtomicInteger counter = new AtomicInteger();
    private final AtomicInteger bypassCount = new AtomicInteger();

    private JToggleButton enabled;
    private JTextArea lowPrivHeaders;
    private JTextArea replaceRules;
    private JTextArea markers;
    private JTextField unauthStrip;
    private JTextField enforcedRegex;
    private JTextField ignoreMethods;
    private JCheckBox testUnauth;
    private JCheckBox scopeOnly;
    private JCheckBox skipStatic;
    private JCheckBox dedupe;
    private JCheckBox fromRepeater;
    private JCheckBox reportIssues;
    private JLabel stats;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "authguard", 6);
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(NAME, ui);
        });
        api.http().registerHttpHandler(new Handler());
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        api.logging().logToOutput(NAME + " loaded — configure a low-privilege session in the AuthGuard tab and switch it ON.");
    }

    // ------------------------------------------------------------------ UI

    private JComponent buildUi() {
        Font mono = Ui.mono(api);
        enabled = new JToggleButton("AuthGuard is OFF");
        enabled.addActionListener(e -> enabled.setText(enabled.isSelected() ? "AuthGuard is ON" : "AuthGuard is OFF"));

        lowPrivHeaders = Ui.area(5, Ui.pref(api, "ag.headers",
                "# Headers of the LOW-PRIVILEGE user (replace the originals)\n# Cookie: session=LOW_PRIV_SESSION\n# Authorization: Bearer LOW_PRIV_TOKEN\n"
                        + "# Several roles? Start each with a [name] line, optionally with its own rewrite rules:\n"
                        + "# [user]\n# Cookie: session=USER_SESSION\n# [other-tenant]\n# Cookie: session=TENANT_B_SESSION\n# tenant_id=1 => tenant_id=2\n"), mono);
        replaceRules = Ui.area(3, Ui.pref(api, "ag.rules",
                "# Optional raw request rewrites:  regex => replacement\n# csrf_token=[a-f0-9]+ => csrf_token=LOWPRIV_CSRF\n"), mono);
        unauthStrip = new JTextField(Ui.pref(api, "ag.strip", "Cookie, Authorization, X-Api-Key, X-Auth-Token, X-Access-Token"), 40);
        enforcedRegex = new JTextField(Ui.pref(api, "ag.enforced", "(?i)(access denied|unauthori[sz]ed|forbidden|please log ?in|sign in to continue|not allowed)"), 40);
        ignoreMethods = new JTextField(Ui.pref(api, "ag.ignoreMethods", "OPTIONS, HEAD"), 12);
        testUnauth = new JCheckBox("Also test unauthenticated", Ui.prefBool(api, "ag.unauth", true));
        scopeOnly = new JCheckBox("In-scope only", Ui.prefBool(api, "ag.scope", true));
        skipStatic = new JCheckBox("Skip static files", Ui.prefBool(api, "ag.static", true));
        dedupe = new JCheckBox("Test each endpoint once", Ui.prefBool(api, "ag.dedupe", true));
        fromRepeater = new JCheckBox("Include Repeater traffic", Ui.prefBool(api, "ag.repeater", false));
        reportIssues = new JCheckBox("Report bypasses as Burp issues", Ui.prefBool(api, "ag.issues", true));
        stats = new JLabel("Tested: 0 | Bypassed: 0");

        JButton save = Ui.button("Save settings", e -> saveSettings());
        JButton reset = Ui.button("Reset dedupe cache", e -> seen.clear());

        markers = Ui.area(3, Ui.pref(api, "ag.markers", "# Optional: data only the privileged user may see, one per line\n# e.g. admin@corp.example, another tenant's name, an API key prefix\n"), Ui.mono(api));
        markers.setToolTipText("If a replayed response contains one of these values (and the original does too), it is a bypass even when the page looks different.");
        JPanel left = Ui.stack(
                Ui.titled("Low-privilege identities (headers; [role] lines for several)", Ui.scroll(lowPrivHeaders)),
                Ui.titled("Request rewrite rules", Ui.scroll(replaceRules)),
                Ui.titled("Privileged data markers (leak = bypass)", Ui.scroll(markers)));
        JPanel right = Ui.stack(
                Ui.field("Headers removed for unauth test: ", unauthStrip),
                Ui.field("'Access denied' regex: ", enforcedRegex),
                Ui.field("Ignore methods: ", ignoreMethods),
                Ui.row(testUnauth, scopeOnly, skipStatic),
                Ui.row(dedupe, fromRepeater, reportIssues),
                Ui.row(enabled, save, reset, stats));
        JPanel config = new JPanel(new GridLayout(1, 2, 8, 0));
        config.add(left);
        config.add(right);

        table = new ResultsTable(api,
                new String[]{"#", "Method", "URL", "Original", "Low-priv", "Low-priv verdict", "Unauth", "Unauth verdict"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class, String.class, String.class, String.class});
        table.persistIn("table");
        table.setColumnWidths(45, 60, 480, 90, 90, 120, 90, 120);
        table.addToolbarComponent(Ui.button("Access matrix…", e -> exportMatrix()));

        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.header("AuthGuard — access control tester",
                "Replays every proxied request as a low-privilege user and without credentials, then compares responses. "
                        + "<b>BYPASSED</b> = same data returned, <b>SUSPICIOUS</b> = similar, <b>ENFORCED</b> = blocked."), BorderLayout.NORTH);
        top.add(config, BorderLayout.CENTER);

        JPanel root = new JPanel(new BorderLayout());
        root.add(top, BorderLayout.NORTH);
        root.add(table, BorderLayout.CENTER);
        return root;
    }

    /** Endpoint × identity matrix of the current results. */
    AccessMatrix matrix() {
        List<String[]> rows = new ArrayList<>();
        for (ResultsTable.Row r : table.rows())
            rows.add(new String[]{String.valueOf(r.value(1)), String.valueOf(r.value(2)), String.valueOf(r.value(5)), String.valueOf(r.value(7))});
        List<String> order = new ArrayList<>();
        for (Verdict.Role r : roles()) order.add(r.name());
        return AccessMatrix.build(rows, order);
    }

    private void exportMatrix() {
        AccessMatrix m = matrix();
        if (m.cells.isEmpty()) {
            JOptionPane.showMessageDialog(Ui.parent(api, table), "No results yet.");
            return;
        }
        JFileChooser fc = new JFileChooser();
        fc.setSelectedFile(new java.io.File("access-matrix.html"));
        fc.setDialogTitle("Save access matrix (.html, .md or .csv)");
        if (fc.showSaveDialog(Ui.parent(api, table)) != JFileChooser.APPROVE_OPTION) return;
        java.io.File f = fc.getSelectedFile();
        String n = f.getName().toLowerCase();
        String text = n.endsWith(".md") ? m.markdown() : n.endsWith(".csv") ? m.csv() : m.html();
        Workers.run(api, pool, () -> {
            try {
                java.nio.file.Files.writeString(f.toPath(), text, java.nio.charset.StandardCharsets.UTF_8);
                api.logging().logToOutput(NAME + ": access matrix written to " + f);
            } catch (java.io.IOException ex) {
                api.logging().logToError(NAME + ": could not write " + f + ": " + ex.getMessage());
            }
        });
    }

    private void saveSettings() {
        Ui.savePref(api, "ag.headers", lowPrivHeaders.getText());
        Ui.savePref(api, "ag.rules", replaceRules.getText());
        Ui.savePref(api, "ag.markers", markers.getText());
        Ui.savePref(api, "ag.strip", unauthStrip.getText());
        Ui.savePref(api, "ag.enforced", enforcedRegex.getText());
        Ui.savePref(api, "ag.ignoreMethods", ignoreMethods.getText());
        Ui.savePrefBool(api, "ag.unauth", testUnauth.isSelected());
        Ui.savePrefBool(api, "ag.scope", scopeOnly.isSelected());
        Ui.savePrefBool(api, "ag.static", skipStatic.isSelected());
        Ui.savePrefBool(api, "ag.dedupe", dedupe.isSelected());
        Ui.savePrefBool(api, "ag.repeater", fromRepeater.isSelected());
        Ui.savePrefBool(api, "ag.issues", reportIssues.isSelected());
    }

    // --------------------------------------------------------------- engine

    private boolean wanted(HttpRequest req, boolean manual) {
        if (!manual) {
            if (scopeOnly.isSelected() && !req.isInScope()) return false;
            if (skipStatic.isSelected() && Net.isStatic(req)) return false;
            for (String m : ignoreMethods.getText().split("[,\\s]+")) {
                if (!m.isBlank() && m.equalsIgnoreCase(req.method())) return false;
            }
            if (dedupe.isSelected() && !seen.add(req.method() + " " + Net.origin(req) + req.pathWithoutQuery())) return false;
        }
        return true;
    }

    /** The replay identities; the global rewrite rules alone count as one identity. */
    List<Verdict.Role> roles() {
        List<Verdict.Role> roles = Verdict.parseRoles(lowPrivHeaders.getText());
        if (roles.isEmpty() && !Verdict.parseRules(replaceRules.getText()).isEmpty())
            roles = List.of(new Verdict.Role("Low-priv", List.of(), List.of()));
        return roles;
    }

    HttpRequest asLowPriv(HttpRequest req, Verdict.Role role) {
        HttpRequest r = req;
        for (String[] h : role.headers()) {
            r = Net.removeHeaderAll(r, h[0]).withAddedHeader(h[0], h[1]);
        }
        List<String[]> rules = new ArrayList<>(role.rules());
        rules.addAll(Verdict.parseRules(replaceRules.getText()));
        if (!rules.isEmpty()) {
            String raw = r.toString();
            for (String[] rule : rules) {
                try {
                    raw = raw.replaceAll(rule[0], rule[1]);
                } catch (PatternSyntaxException | IndexOutOfBoundsException ex) {
                    api.logging().logToError("AuthGuard: bad rewrite rule '" + rule[0] + "': " + ex.getMessage());
                }
            }
            r = HttpRequest.httpRequest(r.httpService(), raw);
        }
        return r;
    }

    HttpRequest asUnauth(HttpRequest req) {
        HttpRequest r = req;
        for (String name : unauthStrip.getText().split("\\s*,\\s*")) {
            if (!name.isBlank()) r = Net.removeHeaderAll(r, name.trim());
        }
        return r;
    }

    private Pattern enforcedPattern() {
        String p = enforcedRegex.getText();
        if (Text.isBlank(p)) return null;
        try {
            return Pattern.compile(p);
        } catch (PatternSyntaxException e) {
            return null;
        }
    }

    private void test(HttpRequestResponse original) {
        HttpRequest req = original.request();
        int os = original.response().statusCode();
        String ob = original.response().bodyToString();
        Pattern denied = enforcedPattern();
        List<Verdict.Role> roles = roles();
        boolean multi = roles.size() > 1 || (roles.size() == 1 && !roles.get(0).name().equals("Low-priv"));

        LinkedHashMap<String, HttpRequestResponse> msgs = new LinkedHashMap<>();
        msgs.put("Original", original);

        // Replay once per role; the row shows the worst verdict and names the roles it applies to.
        HttpRequestResponse low = null;
        Verdict lowV = null;
        List<String> lowCells = new ArrayList<>(), bypassRoles = new ArrayList<>();
        Map<Verdict, List<String>> byVerdict = new java.util.EnumMap<>(Verdict.class);
        for (Verdict.Role role : roles) {
            HttpRequestResponse r = Net.send(api, asLowPriv(req, role));
            Verdict v = Verdict.judge(os, ob, Net.status(r), Net.body(r), denied, Verdict.parseMarkers(markers.getText()));
            if (r != null) msgs.put(multi ? "Low-priv: " + role.name() : "Low-priv", r);
            lowCells.add((multi ? role.name() + " " : "") + (r == null ? "-" : Net.status(r) + " / " + Net.length(r)));
            byVerdict.computeIfAbsent(v, k -> new ArrayList<>()).add(role.name());
            if (v == Verdict.BYPASSED) bypassRoles.add(role.name());
            if (lowV == null || rank(v) > rank(lowV)) { lowV = v; low = r; }
        }
        String lowVerdictCell = lowV == null ? "-" : lowV.name();
        if (multi && lowV != null) {
            List<String> parts = new ArrayList<>();
            byVerdict.forEach((v, names) -> parts.add(v.name() + " (" + String.join(", ", names) + ")"));
            lowVerdictCell = String.join(" · ", parts);
        }
        HttpRequestResponse un = null;
        Verdict unV = null;
        if (testUnauth.isSelected()) {
            un = Net.send(api, asUnauth(req));
            unV = Verdict.judge(os, ob, Net.status(un), Net.body(un), denied, Verdict.parseMarkers(markers.getText()));
            if (un != null) msgs.put("Unauth", un);
        }
        if (lowV == null && unV == null) return;

        boolean bypass = lowV == Verdict.BYPASSED || unV == Verdict.BYPASSED;
        boolean susp = lowV == Verdict.SUSPICIOUS || unV == Verdict.SUSPICIOUS;
        Color color = bypass ? ResultsTable.RED : susp ? ResultsTable.ORANGE : null;
        table.add(new Object[]{
                counter.incrementAndGet(), req.method(), req.url(),
                os + " / " + original.response().body().length(),
                lowCells.isEmpty() ? "-" : String.join(" · ", lowCells),
                lowVerdictCell,
                un == null ? "-" : Net.status(un) + " / " + Net.length(un),
                unV == null ? "-" : unV.name()}, color, msgs);
        if (bypass) bypassCount.incrementAndGet();
        Ui.later(() -> stats.setText("Tested: " + counter.get() + " | Bypassed: " + bypassCount.get()));

        if (bypass && reportIssues.isSelected()) {
            report(original, lowV == Verdict.BYPASSED ? low : null, unV == Verdict.BYPASSED ? un : null, multi ? bypassRoles : List.of());
        }
    }

    static int rank(Verdict v) {
        return v == Verdict.BYPASSED ? 3 : v == Verdict.SUSPICIOUS ? 2 : v == Verdict.ENFORCED ? 1 : 0;
    }

    private void report(HttpRequestResponse original, HttpRequestResponse low, HttpRequestResponse un, List<String> roleNames) {
        List<String> who = new ArrayList<>();
        if (low != null) who.add(roleNames.isEmpty() ? "a <b>low-privilege</b> session" : "the role(s) <b>" + Text.html(String.join(", ", roleNames)) + "</b>");
        if (un != null) who.add("<b>no credentials at all</b>");
        String detail = "The request <b>" + Text.html(original.request().method() + " " + original.request().url())
                + "</b> was replayed with " + String.join(" and ", who)
                + " and the server returned the same status code and an almost identical response body as for the original user."
                + "<br><br>Confirm manually that the response contains data or performs an action the replaying identity must not access.";
        try {
            api.siteMap().add(Issues.issue(
                    un != null ? "Missing authentication (AuthGuard)" : "Broken access control / IDOR (AuthGuard)",
                    detail,
                    "Enforce authorization on the server for every request, based on the authenticated user and the object being accessed. Deny by default.",
                    "Broken access control lets users act outside their intended permissions, for example reading other users' records (IDOR) or calling administrative functions.",
                    original, AuditIssueSeverity.HIGH, AuditIssueConfidence.TENTATIVE,
                    original, low, un));
        } catch (Exception e) {
            // Community edition: issues are not available, the table still shows the result.
        }
    }

    private final class Handler implements HttpHandler {
        @Override
        public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent request) {
            return RequestToBeSentAction.continueWith(request);
        }

        @Override
        public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived response) {
            if (enabled != null && enabled.isSelected()) {
                boolean fromTool = response.toolSource().isFromTool(ToolType.PROXY)
                        || (fromRepeater.isSelected() && response.toolSource().isFromTool(ToolType.REPEATER));
                HttpRequest req = response.initiatingRequest();
                if (fromTool && wanted(req, false)) {
                    HttpRequestResponse rr = HttpRequestResponse.httpRequestResponse(req, response);
                    Workers.run(api, pool, () -> test(rr));
                }
            }
            return ResponseReceivedAction.continueWith(response);
        }
    }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            if (sel.isEmpty()) return List.of();
            JMenuItem item = new JMenuItem("Test access control with AuthGuard (" + sel.size() + ")");
            item.addActionListener(e -> {
                for (HttpRequestResponse rr : sel) {
                    Workers.run(api, pool, () -> {
                        HttpRequestResponse base = Net.ok(rr) ? rr : Net.send(api, rr.request());
                        if (base != null) test(base);
                    });
                }
            });
            return List.of(item);
        }
    }
}
