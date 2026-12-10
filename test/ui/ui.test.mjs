// Browser tests of the Waymark admin UI.
//
// Run against a fresh instance (no admin account yet), e.g.
//   ./waymark -port :8000 -default_inbound_port 8443 > waymark.log &
//   BASE_URL=http://127.0.0.1:8000 WAYMARK_LOG=waymark.log npm test
//
// The first test creates the admin account on the sign-in page (ADMIN_USER,
// ADMIN_PASSWORD), with the setup code from Waymark's output (WAYMARK_LOG, or
// SETUP_CODE). On an instance that has an account already, give its
// credentials instead. The tests create what they need (rules, an ACL, a trusted
// proxy) and remove it again. Any page error, native browser dialog or
// Content-Security-Policy violation fails the run.

import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const tls = require("node:tls");
const https = require("node:https");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const BASE = process.env.BASE_URL || "http://127.0.0.1:8000";
const INBOUND_PORT = Number(process.env.INBOUND_PORT || 8443);
const ADMIN_USER = process.env.ADMIN_USER || "uitest";
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "ui-test-password-1";

// The setup code Waymark printed when it started without an admin account
function setupCode() {
    if (process.env.SETUP_CODE) return process.env.SETUP_CODE;
    if (!process.env.WAYMARK_LOG) return "";
    const log = require("node:fs").readFileSync(process.env.WAYMARK_LOG, "utf8");
    const all = [...log.matchAll(/setup code ([0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4})/g)];
    return all.length ? all[all.length - 1][1] : "";
}
const results = [];
let page, browser;
const pageErrors = [];

function assert(cond, msg) {
    if (!cond) throw new Error(msg);
}

async function test(name, fn) {
    const before = pageErrors.length;
    try {
        await fn();
        assert(pageErrors.length == before, "page error: " + pageErrors.slice(before).join("; "));
        results.push({ name, ok: true });
        console.log("ok   " + name);
    } catch (e) {
        results.push({ name, ok: false, error: e.message });
        console.log("FAIL " + name + "\n     " + e.message);
        await page.screenshot({ path: "failure-" + name.replace(/\W+/g, "_") + ".png", fullPage: true }).catch(() => {});
    }
}

const ev = (fn, arg) => page.evaluate(fn, arg);
const sleep = ms => page.waitForTimeout(ms);
const dialogShown = () => ev(() => $("#wmDialog").is(":visible"));
const dialogButton = i => ev(i => $("#wmDialog .wmDialogButtons button").eq(i).click(), i);
const keepEditing = () => dialogButton(0);
const discard = () => dialogButton(1);
const currentTab = () => ev(() => $(".functiontab:visible").attr("id"));

async function openTab(id) {
    await ev(id => openTabById(id), id);
    await page.waitForFunction(id => $("#" + id).is(":visible"), id, { timeout: 10000 });
    await sleep(800);
}

// Calls an admin API from the page (with the page's CSRF token)
function api(url, data, method = "POST") {
    return ev(([url, data, method]) => new Promise(resolve => {
        $.cjax({ url, method, data, success: d => resolve(d), error: x => resolve({ error: "HTTP " + x.status }) });
    }), [url, data, method]);
}

// Sends a request to the proxy listener: {status, event}
function proxyGet(host, path) {
    return new Promise(resolve => {
        const req = https.request({ host: "127.0.0.1", port: INBOUND_PORT, path, servername: host, headers: { Host: host, "User-Agent": "Mozilla/5.0 uitest" }, rejectUnauthorized: false }, res => {
            res.resume();
            resolve({ status: res.statusCode, event: res.headers["x-waymark-event"] || "" });
        });
        req.on("error", e => resolve({ status: 0, error: e.message }));
        req.end();
    });
}

// A self-signed certificate and key from openssl: {cert, key}
function makeCert(cn, curve = "secp384r1") {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "wmcert-"));
    const key = path.join(dir, "k.pem"), cert = path.join(dir, "c.pem");
    execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:" + curve, "-nodes", "-keyout", key, "-out", cert, "-days", "30", "-subj", "/CN=" + cn, "-addext", "subjectAltName=DNS:" + cn], { stdio: "ignore" });
    const out = { cert: fs.readFileSync(cert, "utf8"), key: fs.readFileSync(key, "utf8") };
    fs.rmSync(dir, { recursive: true, force: true });
    return out;
}

async function main() {
    browser = await chromium.launch({ args: ["--no-proxy-server"] });
    page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
    page.on("pageerror", e => pageErrors.push(e.message));
    page.on("dialog", d => { pageErrors.push("native " + d.type() + " dialog: " + d.message()); d.dismiss(); });
    page.on("console", m => { if (/Content.Security.Policy/i.test(m.text())) pageErrors.push("CSP: " + m.text()); });
    // Violations in frames too
    await page.addInitScript(() => document.addEventListener("securitypolicyviolation", e => console.error("Content-Security-Policy violation: " + e.violatedDirective + " " + e.blockedURI)));

    await test("sign-in page: creates the admin account with the setup code, shows errors under the form, signs in", async () => {
        await page.goto(BASE + "/", { waitUntil: "networkidle" });
        await sleep(1000);
        assert(page.url().includes("login"), "the console opened without signing in: " + page.url());
        const register = await page.evaluate(() => $("#regsiterbtn").is(":visible"));
        if (register) {
            const code = setupCode();
            assert(code != "", "no setup code: set WAYMARK_LOG to Waymark's output (or SETUP_CODE)");
            assert(await page.evaluate(() => $("#setupCode").is(":visible")), "the setup code field is not shown");
            await page.fill("#username", ADMIN_USER);
            await page.fill("#magic", ADMIN_PASSWORD);
            await page.fill("#repeatMagic", ADMIN_PASSWORD + "x");
            await page.fill("#setupCode", code);
            await page.click("#regsiterbtn");
            await sleep(500);
            assert(await page.evaluate(() => $("#errmsg").is(":visible") && $("#errmsg").text().includes("do not match")), "a password mismatch is not shown under the form");
            await page.fill("#repeatMagic", ADMIN_PASSWORD);
            // Wrong setup code sent to the API
            const wrong = await page.evaluate(async (u) => {
                const r = await fetch("/api/auth/register", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
                    body: new URLSearchParams({ username: u, password: "x-password-1", setupcode: "0000-0000-0000" }) });
                return await r.text();
            }, ADMIN_USER + "-wrongcode");
            assert(/setup code is wrong/.test(wrong), "a wrong setup code was not refused: " + wrong);
            await page.fill("#setupCode", "0000-0000-0000");
            await page.click("#regsiterbtn");
            await sleep(800);
            assert(await page.evaluate(() => $("#errmsg").is(":visible") && $("#errmsg").text().includes("setup code")), "a wrong setup code is not shown under the form");
            await page.fill("#setupCode", code.toLowerCase());
            await page.click("#regsiterbtn");
            await page.waitForLoadState("networkidle");
            await sleep(1500);
        }
        assert(await page.evaluate(() => $("#forgotLink").is(":visible")), "the Forgot password link is not shown");
        const reset = await page.evaluate(async () => (await fetch("/reset.html")).text());
        assert(reset.includes("-set-admin-password"), "the password reset page does not explain -set-admin-password");
        await page.fill("#username", ADMIN_USER);
        await page.fill("#magic", ADMIN_PASSWORD + "-wrong");
        await page.click("#loginbtn");
        await sleep(1200);
        assert(await page.evaluate(() => $("#errmsg").is(":visible") && $("#errmsg").text().trim().length > 0), "a wrong password is not shown under the form");
        await page.fill("#magic", ADMIN_PASSWORD);
        await page.click("#loginbtn");
        await page.waitForFunction(() => typeof openTabById == "function", null, { timeout: 15000 });
        await page.waitForLoadState("networkidle");
        await sleep(2000);
        assert(!page.url().includes("login"), "still on the sign-in page");
    });

    const TABS = ["status", "httprp", "rules", "redirectset", "setroot", "access", "aclobjects", "trustproxy", "sso",
        "waf", "cert", "tlssettings", "acme", "dnscreds", "utm", "stats", "logs", "capture", "globalsettings", "ha", "webserv",
        "logsettings", "syslogs", "utils", "account", "about"];

    await test("linking a label to its field after the values are recorded is not a change", async () => {
        const changed = await ev(() => {
            const box = $(`<div class="ui form"><div class="field"><label>Name</label><input type="text" name="n" value="a"></div><div class="field"><label>Other</label><input type="text" value="b"></div></div>`).appendTo("body");
            const area = wmTrackChanges(box[0]);
            area.reset();
            wmLinkFieldLabels(box[0]);
            const linked = box.find("label").get().every(l => l.htmlFor != "");
            const dirty = area.check();
            box.remove();
            return { linked, dirty };
        });
        assert(changed.linked, "the labels were not linked to their fields");
        assert(!changed.dirty, "linking the labels counted as an unsaved change");
    });

    await test("every page opens without errors and with nothing unsaved", async () => {
        for (const t of TABS) {
            await openTab(t);
            assert(await currentTab() == t, "page " + t + " did not open");
        }
        await sleep(1500);
        const dirty = [];
        for (const t of TABS) if (await ev(t => wmHasUnsavedChanges("#" + t), t)) dirty.push(t);
        assert(dirty.length == 0, "pages report unsaved changes when nothing was changed: " + dirty.join(", "));
    });

    await test("leaving a page with unsaved changes asks first; Discard puts the saved value back", async () => {
        await openTab("globalsettings");
        const saved = await ev(() => $("#idleTimeoutInput").val());
        await ev(() => $("#idleTimeoutInput").val("12345").trigger("input"));
        await sleep(200);
        assert(await ev(() => $("#proxyTimeoutSaveBtn").hasClass("wmUnsaved")), "the Save button is not highlighted");
        await ev(() => openTabById("status"));
        await sleep(300);
        assert(await dialogShown(), "no unsaved-changes dialog");
        await keepEditing();
        await sleep(200);
        assert(await currentTab() == "globalsettings", "Keep editing left the page");
        assert(await ev(() => $("#idleTimeoutInput").val()) == "12345", "Keep editing lost the change");
        const prevented = await ev(() => { const e = new Event("beforeunload", { cancelable: true }); window.dispatchEvent(e); return e.defaultPrevented; });
        assert(prevented, "closing the browser tab does not warn");
        await ev(() => openTabById("status"));
        await sleep(300);
        await discard();
        await sleep(500);
        assert(await currentTab() == "status", "Discard did not leave the page");
        await openTab("globalsettings");
        assert(await ev(() => $("#idleTimeoutInput").val()) == saved, "Discard did not restore the saved value");
        assert(!(await ev(() => wmHasUnsavedChanges())), "still unsaved after Discard");
    });

    await test("proxy rule editor: one Save, and closing with changes asks first", async () => {
        const add = await api("/api/proxy/add", { type: "host", rootname: "uitest.example.com", tls: false, ep: "127.0.0.1:9", tags: "" });
        assert(!add || add.error == undefined, "could not create the test rule: " + JSON.stringify(add));
        await openTab("httprp");
        await page.waitForFunction(() => $("tr[eptuuid='uitest.example.com']").length > 0, null, { timeout: 10000 });
        await ev(() => editEndpoint("uitest.example.com".hexEncode()));
        await page.waitForFunction(() => $("#httprpEditModalWrapper").is(":visible"), null, { timeout: 10000 });
        await sleep(1500);
        assert(!(await ev(() => wmHasUnsavedChanges())), "the editor reports changes right after opening");
        await ev(() => $("#httprpEditModalContentWindow .ui.checkbox:visible").filter(function () { return $(this).closest("[data-wm-untracked]").length == 0; }).first().checkbox("toggle"));
        await sleep(300);
        assert(await ev(() => $(".httprpEditSaveGroup .wmUnsaved").length) > 0, "the editor's Save button is not highlighted");
        await ev(() => closeHttpRuleEditor());
        await sleep(300);
        assert(await dialogShown(), "closing the editor did not ask");
        await discard();
        await sleep(500);
        assert(!(await ev(() => $("#httprpEditModalWrapper").is(":visible"))), "the editor stayed open after Discard");
        // Virtual directories open in the editor's side panel
        await ev(() => editEndpoint("uitest.example.com".hexEncode()));
        await sleep(1500);
        await ev(() => quickEditVdir("uitest.example.com"));
        await page.waitForFunction(() => document.querySelector("#httprpEditModal .editor_side_wrapper iframe")?.src.includes("vdirEditor"), null, { timeout: 5000 });
        await sleep(1500);
        const vf = page.frames().find(f => f.url().includes("vdirEditor"));
        assert(vf, "virtual directory panel did not load");
        assert(await vf.evaluate(() => $("#vdirList").text().includes("No virtual directories")), "virtual directory list not shown");
        assert(!(await vf.evaluate(() => wmHasUnsavedChanges())), "the empty virtual directory form reports changes");
        await ev(() => closeHttpRuleEditor());
        await sleep(500);
        assert(!(await dialogShown()), "closing the unchanged editor asked about unsaved changes");
        await api("/api/proxy/del", { ep: "uitest.example.com" });
    });

    await test("additional listening addresses: added as HTTPS, switched to HTTP, removed", async () => {
        const rule = "uitest-listen.example.com", addr = ":18443";
        const add = await api("/api/proxy/add", { type: "host", rootname: rule, tls: false, ep: "127.0.0.1:9", tags: "" });
        assert(!add || add.error == undefined, "could not create the test rule: " + JSON.stringify(add));
        await openTab("httprp");
        await page.waitForFunction(r => $(`tr[eptuuid='${r}']`).length > 0, rule, { timeout: 10000 });
        await ev(r => editEndpoint(r.hexEncode()), rule);
        await page.waitForFunction(() => $("#httprpEditModalWrapper").is(":visible"), null, { timeout: 10000 });
        await sleep(1500);
        await ev(a => { $("#httprpEditModalWrapper .new_listening_port_input").val(a).trigger("input"); $("#httprpEditModalWrapper .addListeningPortBtn").click(); }, addr);
        await sleep(1500);
        let detail = await api("/api/proxy/detail", { type: "host", epname: rule });
        assert(detail.ListeningPortsTLS && detail.ListeningPortsTLS.includes(addr), "the address was not saved as HTTPS: " + JSON.stringify(detail.ListeningPortsTLS));
        assert(await ev(() => $("#httprpEditModalWrapper .listening_ports_list").text().includes("https://:18443")), "the editor does not show the address as HTTPS");
        const host = new URL(BASE).hostname;
        const handshake = await new Promise(resolve => {
            const sock = tls.connect({ host, port: 18443, servername: rule, rejectUnauthorized: false }, () => { sock.end(); resolve(true); });
            sock.on("error", () => resolve(false));
            sock.setTimeout(5000, () => { sock.destroy(); resolve(false); });
        });
        assert(handshake, "the HTTPS listening address did not complete a TLS handshake");
        await ev(() => $("#httprpEditModalWrapper .switchListeningProtoBtn").first().click());
        await sleep(1500);
        detail = await api("/api/proxy/detail", { type: "host", epname: rule });
        assert(!(detail.ListeningPortsTLS || []).includes(addr), "the address did not switch to HTTP");
        assert(await ev(() => $("#httprpEditModalWrapper .listening_ports_list").text().includes("http://:18443")), "the editor does not show the address as HTTP");
        await ev(() => $("#httprpEditModalWrapper .removeListeningPortBtn").first().click());
        await sleep(400);
        await dialogButton(1); // Remove
        await sleep(1500);
        detail = await api("/api/proxy/detail", { type: "host", epname: rule });
        assert(!(detail.ListeningPorts || []).includes(addr), "the address was not removed");
        assert(!(await ev(() => wmHasUnsavedChanges())), "the editor reports unsaved changes");
        await ev(() => closeHttpRuleEditor());
        await sleep(500);
        await api("/api/proxy/del", { ep: rule });
    });

    await test("side panel: clicking outside with unsaved changes asks first", async () => {
        await openTab("acme");
        await ev(() => openACMEManager());
        await page.waitForFunction(() => $(".sideWrapper").is(":visible"), null, { timeout: 5000 });
        await sleep(2000);
        const frame = page.frames().find(f => f.url().includes("snippet/acme.html"));
        assert(frame, "ACME tool did not load");
        await frame.evaluate(() => $("#caRegisterEmail").val("ui-test@example.com").trigger("input"));
        await sleep(300);
        await page.mouse.click(200, 500);
        await sleep(400);
        assert(await dialogShown(), "no dialog when closing the panel");
        assert(await ev(() => $(".sideWrapper").is(":visible")), "the panel closed before the answer");
        await discard();
        await sleep(600);
        assert(!(await ev(() => $(".sideWrapper").is(":visible"))), "the panel stayed open after Discard");
    });

    await test("confirmations use the Waymark dialog", async () => {
        const created = await api("/api/acl/create", { name: "UI test ACL", description: "" });
        assert(created && created.id, "could not create the test ACL: " + JSON.stringify(created));
        await openTab("access");
        await ev(id => aclDelete(id, "UI test ACL"), created.id);
        await sleep(300);
        assert(await dialogShown(), "no Waymark confirmation dialog");
        assert(await ev(() => $("#wmDialog .wmDialogMessage").text().includes("UI test ACL")), "the dialog does not name the ACL");
        await dialogButton(0); // Cancel
        await sleep(500);
        let list = await ev(() => $.get("/api/acl/list"));
        assert((list.acls || list).some(a => a.id == created.id), "Cancel deleted the ACL");
        await ev(id => aclDelete(id, "UI test ACL"), created.id);
        await sleep(300);
        await dialogButton(1); // Delete
        await sleep(800);
        list = await ev(() => $.get("/api/acl/list"));
        assert(!(list.acls || list).some(a => a.id == created.id), "the ACL was not deleted");
    });

    await test("names are shown as text, not run as HTML", async () => {
        // A redirect's URLs are stored as given
        const evil = `uitest.example.com/"><img src=x onerror="window.__wmXss=1">`;
        let r = await api("/api/redirect/add", { redirectUrl: evil, destUrl: "https://example.com/", forwardChildpath: true, requireExactMatch: false, redirectType: 307, deviceType: "all" });
        assert(!r || r.error == undefined, "could not add the redirect: " + JSON.stringify(r));
        await openTab("redirectset");
        await ev(() => initRedirectionRuleList());
        await sleep(1500);
        assert(await ev(() => $("#redirectionRuleList, body").find("td:contains('onerror')").length) > 0, "the URL is not shown as text");
        assert(!(await ev(() => window.__wmXss)), "the URL ran as HTML");
        await api("/api/redirect/delete", { redirectUrl: evil });
        // Trusted proxy descriptions are stored and shown as typed
        r = await api("/api/trustedproxy/add", { ip: "198.51.100.77", desc: `Lab "1" & <img src=x onerror="window.__wmXss=1">` });
        assert(!r || r.error == undefined, "could not add the trusted proxy: " + JSON.stringify(r));
        await openTab("trustproxy");
        await ev(() => window.initTrustedProxyTable());
        await sleep(1500);
        const shown = await ev(() => $(".trustedProxyItem[data-ip='198.51.100.77'] .proxy-desc-display").text().trim());
        assert(shown == `Lab "1" & <img src=x onerror="window.__wmXss=1">`, "the description is shown as " + JSON.stringify(shown));
        assert(!(await ev(() => window.__wmXss)), "the description ran as HTML");
        await api("/api/trustedproxy/remove", { ip: "198.51.100.77" });
    });

    await test("TCP / UDP rule editor: one Save, and closing with changes asks first", async () => {
        const r = await api("/api/l4proxy/config/add", { name: "UI test L4", listenAddr: ":18999", proxyAddr: "127.0.0.1:9", useTCP: true, useUDP: false, timeout: 10, proxyProtocolVersion: 0, enableLogging: false, accessRuleUUID: "allow-all" });
        assert(r && r.error == undefined, "could not create the test rule: " + JSON.stringify(r));
        await openTab("httprp");
        await ev(() => typeof initL4ProxyList == "function" && initL4ProxyList(true));
        await page.waitForFunction(id => $(`tr.l4Row[uuid="${id}"]`).length > 0, r, { timeout: 10000 });
        await ev(id => editL4Proxy(id), r);
        await page.waitForFunction(() => $("#l4EditModalWrapper").is(":visible"), null, { timeout: 5000 });
        await sleep(1500);
        assert(!(await ev(() => wmHasUnsavedChanges("#l4EditModalWrapper"))), "the editor reports changes right after opening");
        await ev(() => { let i = $("#l4EditModalContentWindow input[type=text]:visible").filter(function () { return $(this).closest("[data-wm-untracked]").length == 0; }).first(); i.val(i.val() + "1").trigger("input"); });
        await sleep(300);
        assert(await ev(() => $("#l4EditModal .l4EditSaveBtn").hasClass("wmUnsaved")), "the editor's Save button is not highlighted");
        await ev(() => closeL4ProxyEditor());
        await sleep(300);
        assert(await dialogShown(), "closing the editor did not ask");
        await discard();
        await sleep(600);
        assert(!(await ev(() => $("#l4EditModalWrapper").is(":visible"))), "the editor stayed open after Discard");
        await api("/api/l4proxy/config/delete", { uuid: r });
    });

    await test("high availability page: unsaved settings are kept until Save and apply", async () => {
        await openTab("ha");
        await sleep(1500);
        assert(!(await ev(() => wmHasUnsavedChanges("#ha"))), "the HA page reports changes when nothing changed");
        await ev(() => $("#haRouterId").val("77").trigger("input"));
        await sleep(200);
        assert(await ev(() => $("#haSaveBtn").hasClass("wmUnsaved")), "Save and apply is not highlighted");
        await ev(() => openTabById("status"));
        await sleep(300);
        assert(await dialogShown(), "leaving the HA page did not ask");
        await discard();
        await sleep(1500);
        await openTab("ha");
        assert(await ev(() => $("#haRouterId").val()) != "77", "Discard kept the change");
    });

    await test("TLS profile: shows the saved profile, saves a new one with Save", async () => {
        await openTab("tlssettings");
        const saved = await api("/api/cert/tlsProfile", {}, "GET");
        assert(["legacy", "compatible", "intermediate", "modern"].includes(saved), "unexpected TLS profile: " + JSON.stringify(saved));
        assert(await ev(() => $("#tlsProfileSlider button.active").attr("data-profile")) == saved, "the slider does not show the saved profile");
        const other = saved == "modern" ? "intermediate" : "modern";
        await ev(p => $(`#tlsProfileSlider button[data-profile=${p}]`).click(), other);
        await sleep(200);
        assert(await ev(() => $("#tlsProfileSaveBtn").hasClass("wmUnsaved")), "Save is not highlighted after picking a profile");
        assert(await api("/api/cert/tlsProfile", {}, "GET") == saved, "picking a profile saved it without Save");
        assert((await ev(() => $("#tlsProfileHint").text())).length > 0, "no description of the picked profile");
        await ev(() => $("#tlsProfileSaveBtn").click());
        await sleep(1500);
        assert(await api("/api/cert/tlsProfile", {}, "GET") == other, "Save did not save the profile");
        assert(!(await ev(() => $("#tlsProfileSaveBtn").hasClass("wmUnsaved"))), "still unsaved after Save");
        assert((await api("/api/cert/tlsProfile", { profile: "bogus" })).error, "an unknown profile was accepted");
        assert((await api("/api/cert/tlsProfile", { profile: saved })) == "OK", "could not put the profile back");
    });

    await test("certificate key type: P-384 by default, saved with Save, self-signed certificates follow it", async () => {
        await openTab("tlssettings");
        await sleep(800);
        const saved = await api("/api/cert/keyType", {}, "GET");
        assert(saved.keyType == "ecdsa-p384", "the default key type is not ECDSA P-384: " + JSON.stringify(saved));
        const options = await ev(() => $("#certKeyType option").map(function(){ return this.value; }).get());
        assert(JSON.stringify(options) == JSON.stringify(["ecdsa-p384", "rsa-2048", "rsa-3072", "rsa-4096"]), "unexpected key types: " + options);
        assert(await ev(() => $("#certKeyType").val()) == "ecdsa-p384", "the setting does not show the saved key type");
        assert(!(await ev(() => wmHasUnsavedChanges())), "the page reports changes right after opening");
        await ev(() => $("#certKeyType").val("rsa-2048").trigger("change"));
        await sleep(200);
        assert(await ev(() => $("#certKeyTypeSaveBtn").hasClass("wmUnsaved")), "Save is not highlighted after picking a key type");
        assert((await api("/api/cert/keyType", {}, "GET")).keyType == "ecdsa-p384", "picking a key type saved it without Save");
        await ev(() => $("#certKeyTypeSaveBtn").click());
        await sleep(2500);
        assert((await api("/api/cert/keyType", {}, "GET")).keyType == "rsa-2048", "Save did not save the key type");
        const keyOf = async name => ((await api("/api/cert/overview", {}, "GET")).certs.find(c => c.name == name) || {}).keys;
        assert((await keyOf("waymark-admin-console")).key == "RSA 2048", "the admin console certificate was not replaced: " + JSON.stringify(await keyOf("waymark-admin-console")));
        await openTab("cert");
        await sleep(1500);
        assert(/RSA 2048/.test(await ev(() => $("#certifiedDomainList").text())), "the certificate list does not show the key");
        assert((await api("/api/cert/keyType", { keyType: "ecdsa-p256" })).error, "ECDSA P-256 was accepted");
        assert((await api("/api/cert/keyType", { keyType: "ecdsa-p384" })) == "OK", "could not put the key type back");
        await sleep(1000);
        assert((await keyOf("waymark-admin-console")).key == "ECDSA P-384", "the admin console certificate is not ECDSA P-384 again");
    });

    await test("certificates: paste, check, save, details, fallback, served certificate in the rule editor, delete", async () => {
        const host = "uitest-cert.example.com";
        const good = makeCert(host);
        const other = makeCert("other.example.com");
        await openTab("cert");
        await ev(() => { $("#certAddAccordion").accordion("open", 0); $("#certAddForm input[name=certSource][value=paste]").prop("checked", true).trigger("change"); });
        await sleep(300);
        // A key that belongs to another certificate is refused
        await ev(([c, k]) => { $("#certPasteInput").val(c).trigger("input"); $("#keyPasteInput").val(k).trigger("input"); }, [good.cert, other.key]);
        await ev(() => checkCertificateUpload());
        await sleep(1200);
        assert(/does not belong/.test(await ev(() => $("#certPreview").text())), "a mismatched key was not reported");
        assert(await ev(() => $("#certSaveBtn").hasClass("disabled")), "Save is enabled for a mismatched key");
        await ev(k => $("#keyPasteInput").val(k).trigger("input"), good.key);
        await ev(() => checkCertificateUpload());
        await sleep(1200);
        assert(new RegExp(host).test(await ev(() => $("#certPreview").text())), "the preview does not show the host name");
        assert(/self-signed/.test(await ev(() => $("#certPreview").text())), "the preview does not warn about a self-signed certificate");
        assert(await ev(() => $("#certNameInput").val()) == host, "the name was not filled in");
        assert(!(await ev(() => $("#certSaveBtn").hasClass("disabled"))), "Save is not enabled after a good check");
        await ev(() => saveCertificateUpload());
        await sleep(1500);
        const ov = await api("/api/cert/overview", {}, "GET");
        const saved = ov.certs.find(c => c.name == host);
        assert(saved && saved.source == "uploaded" && saved.keys.key == "ECDSA P-384", "the certificate was not saved: " + JSON.stringify(saved));
        assert(!(await ev(() => wmHasUnsavedChanges("#cert"))), "the page reports changes after Save");
        assert(new RegExp(host).test(await ev(() => $("#certifiedDomainList").text())), "the list does not show the certificate");
        await ev(n => openCertificateDetails(n), host);
        await sleep(800);
        assert(await ev(() => $("#certDetailDialog").is(":visible")), "the details did not open");
        assert((await ev(() => $("#certDetailBody").text())).includes(saved.sha256), "the details do not show the fingerprint");
        await ev(() => closeCertificateDetails());
        // Fallback
        await ev(n => $("#certFallbackSelect").val(n).trigger("change"), host);
        await sleep(200);
        assert(await ev(() => $("#certFallbackSaveBtn").hasClass("wmUnsaved")), "Save is not highlighted after picking a fallback");
        await ev(() => saveFallbackCertificate());
        await sleep(1000);
        assert((await api("/api/cert/overview", {}, "GET")).fallback == host, "the fallback was not saved");
        await ev(() => $("#certFallbackSelect").val("").trigger("change"));
        await ev(() => saveFallbackCertificate());
        await sleep(1000);
        assert((await api("/api/cert/overview", {}, "GET")).fallback == "", "the fallback was not removed");
        // The rule editor shows the certificate each host name gets
        await api("/api/proxy/add", { type: "host", rootname: host, tls: false, ep: "127.0.0.1:9", tags: "" });
        await api("/api/proxy/add", { type: "host", rootname: "uitest-nocert.example.com", tls: false, ep: "127.0.0.1:9", tags: "" });
        const resolved = await api("/api/cert/resolve?domain=" + host, {}, "GET");
        assert(resolved.domain_info[host].cert == host && resolved.domain_info[host].covers, "the rule's certificate was not resolved: " + JSON.stringify(resolved.domain_info));
        const none = await api("/api/cert/resolve?domain=uitest-nocert.example.com", {}, "GET");
        assert(none.domain_info["uitest-nocert.example.com"].generated && !none.domain_info["uitest-nocert.example.com"].covers, "a host without a certificate is not reported: " + JSON.stringify(none.domain_info));
        assert((await api("/api/cert/overview", {}, "GET")).generatedFor.includes("uitest-nocert.example.com"), "the overview does not list the host without a certificate");
        await openTab("httprp");
        await page.waitForFunction(r => $(`tr[eptuuid='${r}']`).length > 0, "uitest-nocert.example.com", { timeout: 10000 });
        await ev(() => editEndpoint("uitest-nocert.example.com".hexEncode()));
        await sleep(1500);
        await ev(() => $("#httprpEditModalWrapper .hrpedit_menu_item[cfgpage=ssl]").click());
        await sleep(1000);
        assert(/does not cover this name/.test(await ev(() => $("#httprpEditModalWrapper .Tls_resolve_list").text())), "the rule editor does not warn about the missing certificate");
        await ev(() => closeHttpRuleEditor());
        await sleep(500);
        await api("/api/proxy/del", { ep: host });
        await api("/api/proxy/del", { ep: "uitest-nocert.example.com" });
        // Delete
        await openTab("cert");
        await ev(n => deleteCertificate(n), host);
        await sleep(300);
        await dialogButton(1);
        await sleep(1200);
        assert(!(await api("/api/cert/overview", {}, "GET")).certs.some(c => c.name == host), "the certificate was not deleted");
    });

    await test("ACME tool: a finished request shows that it completed and offers Done", async () => {
        await openTab("acme");
        await ev(() => openACMEManager());
        await page.waitForFunction(() => $(".sideWrapper").is(":visible"), null, { timeout: 5000 });
        await sleep(2000);
        const frame = page.frames().find(f => f.url().includes("snippet/acme.html"));
        assert(frame, "ACME tool did not load");
        const name = (await api("/api/cert/overview", {}, "GET")).certs[0].name;
        await frame.evaluate(n => showObtainDone(n), name);
        await sleep(1000);
        assert(await frame.evaluate(() => $("#obtainDone").is(":visible")), "no completion message");
        assert(/Valid until/.test(await frame.evaluate(() => $("#obtainDoneDetails").text())), "the completion message does not describe the certificate");
        assert(!(await frame.evaluate(() => $("#obtainButton").is(":visible"))), "Get Certificate is still offered");
        await frame.evaluate(() => $("#obtainDoneClose").click());
        await sleep(800);
        assert(!(await ev(() => $(".sideWrapper").is(":visible"))), "Done did not close the panel");
    });

    await test("destinations: read and pin the destination's certificate", async () => {
        const rule = "uitest-pin.example.com";
        await api("/api/proxy/add", { type: "host", rootname: rule, tls: true, ep: "127.0.0.1:" + INBOUND_PORT, tags: "" });
        await openTab("httprp");
        await page.waitForFunction(r => $(`tr[eptuuid='${r}']`).length > 0, rule, { timeout: 10000 });
        await ev(r => editEndpoint(r.hexEncode()), rule);
        await sleep(1500);
        await ev(() => $("#httprpEditModalWrapper .hrpedit_menu_item[cfgpage=upstream]").click());
        await sleep(500);
        await ev(() => $("#httprpEditModalWrapper .editUpstreamButton").click());
        await sleep(2000);
        const uf = page.frames().find(f => f.url().includes("snippet/upstreams.html"));
        assert(uf, "the destination editor did not load");
        const id = await uf.evaluate(() => $(".upstreamEntry").first().attr("data-domid"));
        await uf.evaluate(id => handleUpstreamOriginEdit(id), id);
        await uf.evaluate(id => peekUpstreamCert(id), id);
        await sleep(1500);
        assert(/[0-9A-F]{64}/.test(await uf.evaluate(() => $(".peekResult").text())), "the destination's certificate was not read");
        await uf.evaluate(id => usePeekedCert(id, 0, "pin"), id);
        await sleep(300);
        assert(await uf.evaluate(() => $(".certCheckPin").is(":visible")), "the pin field is not shown");
        await uf.evaluate(id => saveUpstreamUpdate(id), id);
        await sleep(1500);
        const list = await api("/api/proxy/upstream/list?ep=" + rule, {}, "GET");
        const up = (list.ActiveOrigins || [])[0] || {};
        assert(/^[0-9A-F]{64}$/.test(up.TLSPinnedSHA256 || "") && !up.SkipCertValidations, "the pin was not saved: " + JSON.stringify(up));
        const bad = await api("/api/proxy/upstream/update", { ep: rule, origin: up.OriginIpOrDomain, payload: JSON.stringify(Object.assign({}, up, { TLSPinnedSHA256: "abc" })), active: true });
        assert(bad && bad.error, "an invalid pin was accepted");
        await ev(() => wmDiscardChanges());
        await ev(() => { if (typeof hideEditorSideWrapper == "function") hideEditorSideWrapper(); closeHttpRuleEditor(); });
        await sleep(500);
        if (await dialogShown()) { await discard(); await sleep(300); }
        await api("/api/proxy/del", { ep: rule });
    });

    await test("TLS profile exceptions: add, test, reorder, save and remove", async () => {
        await openTab("tlssettings");
        await sleep(800);
        const before = await api("/api/cert/tlsProfileExceptions", {}, "GET");
        assert(Array.isArray(before), "unexpected exceptions: " + JSON.stringify(before));
        const add = async (type, value, profile, comment, not = false) => {
            await ev(() => openTlsExceptionForm(-1));
            await ev(([type, value, profile, comment, not]) => {
                $("#tlsExcSrcType").val(type).trigger("change");
                if (type == "address") $("#tlsExcAddress").val(value);
                if (type == "object") $("#tlsExcObject").val(value);
                $("#tlsExcNot").prop("checked", not);
                $("#tlsExcProfile").val(profile);
                $("#tlsExcComment").val(comment);
                submitTlsExceptionForm();
            }, [type, value, profile, comment, not]);
            await sleep(150);
        };
        await add("address", "10.20.0.0/24", "compatible", "UI test printers");
        await add("object", "private-networks", "modern", "UI test outside", true);
        assert(await ev(() => $("#tlsExcSaveBtn").hasClass("wmUnsaved")), "Save is not highlighted after adding exceptions");
        assert((await api("/api/cert/tlsProfileExceptions", {}, "GET")).length == before.length, "adding saved the list without Save");
        // Move the second one up and save
        await ev(n => moveTlsException(n - 1, -1), before.length + 2);
        await ev(() => saveTlsExceptions());
        await sleep(1200);
        const saved = await api("/api/cert/tlsProfileExceptions", {}, "GET");
        const mine = saved.filter(e => (e.comment || "").startsWith("UI test"));
        assert(mine.length == 2 && mine[0].comment == "UI test outside" && mine[0].source.not && mine[1].source.value == "10.20.0.0/24", "not saved in order: " + JSON.stringify(mine));
        assert(!(await ev(() => $("#tlsExcSaveBtn").hasClass("wmUnsaved"))), "still unsaved after Save");
        // Test addresses
        await ev(() => { $("#tlsExcTestIp").val("8.8.8.8"); testTlsException(); });
        await sleep(600);
        assert(/Modern/.test(await ev(() => $("#tlsExcTestResult").text())), "8.8.8.8 did not get Modern: " + await ev(() => $("#tlsExcTestResult").text()));
        await ev(() => { $("#tlsExcTestIp").val("not an ip"); testTlsException(); });
        await sleep(600);
        assert(/IP address/.test(await ev(() => $("#tlsExcTestResult").text())), "a bad address was not refused");
        const bad = await api("/api/cert/tlsProfileExceptions", { exceptions: JSON.stringify([{ enabled: true, source: { type: "ip", value: "nope" }, profile: "legacy" }]) });
        assert(bad.error, "an invalid exception was saved");
        for (let k = 0; k < 2; k++) {
            await ev(() => { let i = tlsExcList.findIndex(e => (e.comment || "").startsWith("UI test")); if (i >= 0) deleteTlsException(i); });
        }
        await ev(() => saveTlsExceptions());
        await sleep(1200);
        assert((await api("/api/cert/tlsProfileExceptions", {}, "GET")).length == before.length, "the test exceptions were not removed");
    });

    await test("refused TLS handshakes: listed with the reason, cleared with Clear", async () => {
        await openTab("tlssettings");
        await ev(() => loadTlsFailures());
        await sleep(800);
        const data = await api("/api/cert/tlsFailures", {}, "GET");
        assert(data && data.counts && Array.isArray(data.recent), "unexpected failed handshake data: " + JSON.stringify(data));
        assert((await ev(() => $("#tlsFailuresCounts").text())).length > 0, "no summary of refused handshakes");
        const rows = await ev(() => $("#tlsFailuresTable tbody tr").length);
        assert(rows == data.recent.length, "the table shows " + rows + " rows for " + data.recent.length + " failures");
        if (process.env.TLS_FAILURE_EXPECTED) {
            assert(data.counts.version + data.counts.cipher > 0, "the expected refused handshake was not counted");
            assert(await ev(() => $("#tlsFailuresTable").css("display") != "none" && /TLS profile/.test($("#tlsFailuresTable").text())), "the refused handshake is not listed with its reason");
        }
        await ev(() => $("#tlsFailuresClearBtn").click());
        await sleep(800);
        const after = await api("/api/cert/tlsFailures", {}, "GET");
        assert(after.recent.length == 0 && after.counts.version == 0 && after.counts.cipher == 0, "Clear did not clear the list");
        assert(await ev(() => $("#tlsFailuresTable").css("display")) == "none", "the table is still shown after Clear");
        assert(!(await ev(() => wmHasUnsavedChanges("#tlssettings"))), "the panel made the page report unsaved changes");
    });

    await test("web application firewall: blocks an attack, lists it, adds and removes an exclusion", async () => {
        const rule = "uitest-waf.example.com";
        await openTab("waf");
        await ev(() => { $("#wafEnabledToggle").checkbox("set checked"); $("#wafSettingsForm [name=defaultMode]").val("block").trigger("change"); });
        await sleep(200);
        assert(await ev(() => $("#wafSettingsSaveBtn").hasClass("wmUnsaved")), "Save is not highlighted");
        await ev(() => wafSaveSettings());
        await sleep(1000);
        const s = await api("/api/waf/settings", {}, "GET");
        assert(s.enabled && s.defaultMode == "block", "settings not saved: " + JSON.stringify(s));
        const add = await api("/api/proxy/add", { type: "host", rootname: rule, tls: false, ep: "127.0.0.1:9", tags: "" });
        assert(!add || add.error == undefined, "could not create the test rule: " + JSON.stringify(add));
        const rs = await api("/api/waf/rule?ep=" + rule, {}, "GET");
        assert(rs.mode == "block", "a new rule did not get the default mode: " + JSON.stringify(rs));
        const res = await proxyGet(rule, "/search?q=" + encodeURIComponent(`1' OR '1'='1' -- <img src=x onerror="window.__wmXss=1">`));
        assert(res.status == 403 && res.event, "the attack was not blocked: " + JSON.stringify(res));
        await openTab("waf");
        await ev(r => wafShowEvents({ rule: r }), rule);
        await sleep(1500);
        assert(await ev(() => $("#wafEvents tr.wafEventRow").length) >= 1, "the event is not listed");
        await ev(id => wafOpenEvent(id), res.event);
        await sleep(1000);
        assert(await ev(() => $("#wafEventDialog").is(":visible")), "the event did not open");
        assert(!(await ev(() => window.__wmXss)), "the request ran as HTML");
        await ev(() => wafShowExclude(0));
        await sleep(300);
        const narrowest = await ev(() => $("#wafEventBody .wafExcludeRow").first().find("input[type=radio]:checked").first().val());
        const hasTarget = await ev(() => !!$("#wafEventBody .wafExcludeRow").first().find("input[value=target]").length);
        assert(narrowest == (hasTarget ? "target" : "path"), "the narrowest scope is not selected: " + narrowest);
        await ev(() => wafAddExclusion(0));
        await sleep(1000);
        const after = await api("/api/waf/rule?ep=" + rule, {}, "GET");
        assert(after.exclusions.length == 1 && after.exclusions[0].path == "/search", "exclusion not saved: " + JSON.stringify(after.exclusions));
        await ev(() => wafCloseEvent());
        await sleep(800);
        assert(await ev(() => $("#wafExclusions tr").length) == 1 && /\/search/.test(await ev(() => $("#wafExclusions").text())), "the exclusion is not listed");
        // The rule editor's Firewall tab shows the rule's settings
        await openTab("httprp");
        await page.waitForFunction(r => $(`tr[eptuuid='${r}']`).length > 0, rule, { timeout: 10000 });
        await ev(r => editEndpoint(r.hexEncode()), rule);
        await sleep(2000);
        const wf = page.frames().find(f => f.url().includes("snippet/waf.html"));
        assert(wf, "the Firewall tab did not load");
        assert(await wf.evaluate(() => $("input[name=mode]:checked").val()) == "block", "the Firewall tab does not show Block");
        assert(await wf.evaluate(() => $("#wfExclusions tr").length) == 1, "the Firewall tab does not list the exclusion");
        assert(!(await ev(() => wmHasUnsavedChanges())), "the editor reports changes right after opening");
        await wf.evaluate(id => { window.wmConfirm = (m, cb) => cb(true); removeExclusion(id); }, after.exclusions[0].id);
        await sleep(1000);
        assert(((await api("/api/waf/rule?ep=" + rule, {}, "GET")).exclusions || []).length == 0, "the exclusion was not removed");
        await ev(() => closeHttpRuleEditor());
        await sleep(500);
        // Dashboard panel
        await openTab("status");
        await sleep(1500);
        assert(Number(await ev(() => $("#wafPanelBlocked").text())) >= 1, "the status panel does not count the blocked request");
        await api("/api/proxy/del", { ep: rule });
        await api("/api/waf/events/clear", {});
        const off = await api("/api/waf/settings", { enabled: false, defaultMode: "detect" });
        assert(!off || off.error == undefined, "could not turn the firewall off: " + JSON.stringify(off));
    });

    await test("admin console sends its security headers", async () => {
        const h = await ev(() => fetch("/", { credentials: "same-origin" }).then(r => ({ csp: r.headers.get("content-security-policy") || "", xfo: r.headers.get("x-frame-options") || "", nosniff: r.headers.get("x-content-type-options") || "" })));
        assert(h.csp.includes("frame-ancestors 'self'") && h.csp.includes("object-src 'none'"), "Content-Security-Policy missing or incomplete: " + h.csp);
        assert(h.xfo == "SAMEORIGIN" && h.nosniff == "nosniff", "X-Frame-Options / X-Content-Type-Options missing");
    });

    await test("status panels: move, resize, hide; kept after a reload", async () => {
        await openTab("status");
        await page.waitForFunction(() => $("#zrPanelSettingsBtn").length > 0, null, { timeout: 5000 });
        await ev(() => $("#zrPanelSettingsBtn").click());
        await sleep(400);
        for (let i = 0; i < 30; i++) await ev(() => $(".zrTile[data-panel=systemResources] .zrTileMoveBtn[data-dir=-1]").click());
        await ev(() => $(".zrTile[data-panel=flowDiagram] .zrTileSizeBtn[data-size=full]").click());
        await ev(() => $(".zrTile[data-panel=cardTotalRequests] .zrTileVisBtn").click());
        await ev(() => $("#zrPanelSettingsBtn").click());
        await sleep(1200);
        await page.reload({ waitUntil: "networkidle" });
        await sleep(2500);
        assert(await ev(() => zrStatusPanels.order()[0]) == "systemResources", "the order was not kept");
        assert(await ev(() => $(".zrTile[data-panel=flowDiagram]").attr("data-size")) == "full", "the width was not kept");
        assert(!(await ev(() => $(".zrTile[data-panel=cardTotalRequests]").is(":visible"))), "the hidden panel is shown");
        await ev(() => { zrStatusPanels.customize(true); $("#zrPanelReset").click(); zrStatusPanels.customize(false); });
        await sleep(1200);
        const saved = await ev(() => $.get("/api/custom/statusPanels"));
        assert(saved.order.length == 0 && Object.keys(saved.visible).length == 0 && Object.keys(saved.sizes).length == 0, "Reset did not clear the layout");
    });

    await test("every page fits a phone screen, and every field and icon button has a name", async () => {
        const problems = [];
        await page.setViewportSize({ width: 390, height: 844 });
        try {
            for (const t of TABS) {
                await openTab(t);
                const r = await ev(t => {
                    const root = document.getElementById(t);
                    const vis = e => e.offsetParent !== null;
                    const named = e => (e.labels && e.labels.length) || e.getAttribute("aria-label") || e.placeholder || e.title || e.closest(".ui.dropdown");
                    return {
                        scroll: document.documentElement.scrollWidth > window.innerWidth + 2,
                        fields: [...root.querySelectorAll("input:not([type=hidden]):not([type=checkbox]):not([type=radio]), select, textarea")].filter(e => vis(e) && !named(e)).map(e => e.id || e.name || e.className),
                        buttons: [...root.querySelectorAll("button")].filter(b => vis(b) && b.innerText.trim() == "" && !b.title && !b.getAttribute("aria-label")).length,
                    };
                }, t);
                if (r.scroll) problems.push(t + ": the page scrolls sideways");
                if (r.fields.length) problems.push(t + ": fields without a name: " + r.fields.join(", "));
                if (r.buttons) problems.push(t + ": " + r.buttons + " icon buttons without a name");
            }
        } finally {
            await page.setViewportSize({ width: 1440, height: 1000 });
        }
        assert(problems.length == 0, problems.join("; "));
    });

    await test("signing out returns to the sign-in page", async () => {
        await ev(() => logout());
        await page.waitForURL(/login/, { timeout: 10000 });
        const body = await page.evaluate(() => fetch("/api/proxy/list?type=host").then(r => r.text()));
        assert(!body.trim().startsWith("["), "the API still returns data after signing out");
    });

    await browser.close();
    const failed = results.filter(r => !r.ok);
    console.log(`\n${results.length - failed.length} passed, ${failed.length} failed`);
    process.exit(failed.length ? 1 : 0);
}

main().catch(async e => {
    console.error(e);
    if (browser) await browser.close();
    process.exit(1);
});
