// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem
//
// The GUI's only script besides htmx (LLD Server 12.2: no inline scripts). It adds the CSRF header to htmx requests
// and runs the WebAuthn ceremonies: sign-in and step-up build the same challenge as mmp-approve,
// SHA-256("MMP-LOGIN-v1" || 0x00 || nonce || lowercase server name) (Common 6.2, 6.3, R215), with the browser's own
// origin; a browser approval signs the object digest the server computed for the reviewed request (Common 6.1),
// which the server accepts only where the POLICY allows browser approvals (simple mode).
"use strict";
(function () {
  function csrf() {
    var m = document.querySelector('meta[name="csrf-token"]');
    return m ? m.getAttribute("content") : "";
  }
  document.addEventListener("htmx:configRequest", function (e) {
    e.detail.headers["X-CSRF-Token"] = csrf();
  });

  function b64u(buf) {
    var s = "", b = new Uint8Array(buf);
    for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function unb64u(s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    var bin = atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function post(url, body) {
    return fetch(url, {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() },
      body: JSON.stringify(body)
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (!r.ok) throw new Error(j.error || ("HTTP " + r.status));
        return j;
      });
    });
  }
  function say(el, text, bad) {
    if (!el) return;
    el.textContent = text;
    el.className = bad ? "msg bad" : "msg";
  }
  async function loginChallenge(nonceB64, serverName) {
    var label = new TextEncoder().encode("MMP-LOGIN-v1");
    var nonce = unb64u(nonceB64);
    var host = new TextEncoder().encode(serverName.toLowerCase());
    var b = new Uint8Array(label.length + 1 + nonce.length + host.length);
    b.set(label, 0); b[label.length] = 0; b.set(nonce, label.length + 1); b.set(host, label.length + 1 + nonce.length);
    return new Uint8Array(await crypto.subtle.digest("SHA-256", b));
  }
  function assertionJSON(cred) {
    var r = cred.response, a = {
      raw_id: b64u(cred.rawId), authenticator_data: b64u(r.authenticatorData),
      client_data_json: b64u(r.clientDataJSON), signature: b64u(r.signature)
    };
    if (r.userHandle && r.userHandle.byteLength) a.user_handle = b64u(r.userHandle);
    return a;
  }
  async function signIn(user, finishURL) {
    var b = await post("/ui/auth/begin", { user: user });
    if (!b.credential_ids.length) throw new Error("no security key is registered for this user name");
    var ch = await loginChallenge(b.nonce, b.server_name);
    var cred = await navigator.credentials.get({ publicKey: {
      challenge: ch, rpId: b.rp_id, userVerification: "required", timeout: 120000,
      allowCredentials: b.credential_ids.map(function (id) { return { type: "public-key", id: unb64u(id) }; })
    }});
    return post(finishURL, { challenge_id: b.challenge_id, assertion: assertionJSON(cred) });
  }

  document.addEventListener("DOMContentLoaded", function () {
    var lf = document.getElementById("login-form");
    if (lf) lf.addEventListener("submit", function (e) {
      e.preventDefault();
      var msg = document.getElementById("login-msg");
      say(msg, "Touch your security key…");
      signIn(lf.elements.user.value.trim(), "/ui/auth/finish").then(function () {
        window.location.assign(lf.getAttribute("data-next") || "/");
      }).catch(function (err) { say(msg, "Sign-in failed: " + err.message, true); });
    });

    var su = document.getElementById("stepup-button");
    if (su) su.addEventListener("click", function () {
      var msg = document.getElementById("stepup-msg");
      say(msg, "Touch your security key…");
      signIn(su.getAttribute("data-user"), "/ui/stepup/finish").then(function () {
        say(msg, "Confirmed for 5 minutes. Going back…");
        window.location.assign(su.getAttribute("data-back") || "/");
      }).catch(function (err) { say(msg, "Not confirmed: " + err.message, true); });
    });

    var ab = document.getElementById("approve-button");
    if (ab) ab.addEventListener("click", async function () {
      var msg = document.getElementById("approve-msg");
      var id = ab.getAttribute("data-id");
      ab.disabled = true;
      try {
        say(msg, "Preparing…");
        var b = await post("/ui/approve/" + encodeURIComponent(id) + "/begin", {});
        say(msg, "Touch your security key to approve " + b.digest + "…");
        var cred = await navigator.credentials.get({ publicKey: {
          challenge: unb64u(b.challenge), rpId: b.rp_id, userVerification: "required", timeout: 120000,
          allowCredentials: b.credential_ids.map(function (c) { return { type: "public-key", id: unb64u(c) }; })
        }});
        var res = await post("/ui/approve/" + encodeURIComponent(id) + "/finish", { pending_id: b.pending_id, assertion: assertionJSON(cred) });
        say(msg, res.message);
      } catch (err) {
        say(msg, "Not approved: " + err.message, true);
        ab.disabled = false;
      }
    });

    // After an OIDC sign-in: continue with a new same-site navigation, so the SameSite=Strict session cookie is sent.
    // On the step-up page of an OIDC user: go on to the provider's fresh sign-in (prompt=login, max_age=300; N334, N335).
    var cont = document.getElementById("continue");
    if (cont && cont.getAttribute("data-auto") === "1") window.location.replace(cont.getAttribute("href"));

    // Names first (29 Nov 2026). Times: the server writes UTC in <time class="t">; here they become the browser's
    // time zone, and the UTC value stays in data-utc, which the stylesheet shows on hover with "UTC" in front.
    var DAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    var MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    function two(n) { return n < 10 ? "0" + n : "" + n; }
    function localText(d, sec) {
      var now = new Date();
      var day0 = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
      var dd = new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
      var diff = Math.round((dd - day0) / 86400000);
      var day = diff === 0 ? "Today" : diff === -1 ? "Yesterday" : diff === 1 ? "Tomorrow"
        : DAYS[d.getDay()] + " " + d.getDate() + " " + MONTHS[d.getMonth()] + (d.getFullYear() !== now.getFullYear() ? " " + d.getFullYear() : "");
      return day + (diff >= -1 && diff <= 1 ? " " : ", ") + two(d.getHours()) + ":" + two(d.getMinutes()) + (sec ? ":" + two(d.getSeconds()) : "");
    }
    function utcText(d) {
      return DAYS[d.getUTCDay()] + " " + d.getUTCDate() + " " + MONTHS[d.getUTCMonth()] + " " + d.getUTCFullYear() + ", " +
        two(d.getUTCHours()) + ":" + two(d.getUTCMinutes());
    }
    function localTimes(root) {
      root.querySelectorAll("time.t:not([data-local])").forEach(function (t) {
        var d = new Date(t.getAttribute("datetime"));
        if (isNaN(d.getTime())) return;
        t.textContent = localText(d, t.getAttribute("data-sec") === "1");
        t.setAttribute("data-local", "1");
        t.setAttribute("aria-label", t.textContent + " (UTC " + t.getAttribute("data-utc") + ")");
      });
    }
    localTimes(document);
    document.addEventListener("htmx:afterSwap", function (e) { localTimes(e.target.parentNode || document); });
    var tz = document.getElementById("tznote");
    if (tz) {
      var off = -new Date().getTimezoneOffset(), name = "";
      try { name = Intl.DateTimeFormat().resolvedOptions().timeZone || ""; } catch (err) { name = ""; }
      var sign = off < 0 ? "-" : "+", abs = Math.abs(off);
      document.querySelectorAll(".tzname").forEach(function (el) { el.textContent = name || ("UTC" + sign + Math.floor(abs / 60)); });
      tz.textContent = "Times are in your browser's time zone" + (name ? ", " + name : "") + " (UTC" + sign + Math.floor(abs / 60) +
        (abs % 60 ? ":" + two(abs % 60) : "") + "). Point at a time to see it in UTC.";
    }

    // Copy buttons of ID chips and commands (delegated, so swapped-in rows work too).
    document.addEventListener("click", function (e) {
      var b = e.target.closest ? e.target.closest("button.copy") : null;
      if (!b || !navigator.clipboard) return;
      var old = b.textContent;
      navigator.clipboard.writeText(b.getAttribute("data-copy")).then(function () {
        b.textContent = "Copied"; b.classList.add("done");
        window.setTimeout(function () { b.textContent = old; b.classList.remove("done"); }, 1500);
      }).catch(function () { b.textContent = "Copy failed"; });
    });

    // A time field of a form is local time; its UTC value goes along in a hidden field and is shown under it.
    document.querySelectorAll("input[data-utc-field]").forEach(function (inp) {
      var hidden = document.getElementById(inp.getAttribute("data-utc-field"));
      var out = document.getElementById(inp.getAttribute("data-utc-text"));
      function sync() {
        var d = inp.value ? new Date(inp.value) : null;
        if (!d || isNaN(d.getTime())) {
          if (hidden) hidden.value = "";
          if (out) out.textContent = inp.getAttribute("data-empty") || "";
          return;
        }
        if (hidden) hidden.value = d.getUTCFullYear() + "-" + two(d.getUTCMonth() + 1) + "-" + two(d.getUTCDate()) + "T" +
          two(d.getUTCHours()) + ":" + two(d.getUTCMinutes()) + "Z";
        if (out) out.textContent = "UTC " + utcText(d);
      }
      inp.addEventListener("input", sync); inp.addEventListener("change", sync);
      if (inp.form) inp.form.addEventListener("submit", sync);
      sync();
    });

    // The job form: what the job will be listed as, from the label or from the task and the chosen devices.
    var lf2 = document.getElementById("job-form");
    if (lf2) {
      var prev = document.getElementById("listed-as"), note = document.getElementById("listed-note");
      var listed = function () {
        var label = lf2.elements.label.value.trim();
        var opt = lf2.elements.task.options[lf2.elements.task.selectedIndex];
        var task = opt ? opt.getAttribute("data-name") : "";
        var hosts = [];
        lf2.querySelectorAll("input[name=device]:checked").forEach(function (c) { var n = c.parentNode.querySelector(".name"); hosts.push(n ? n.textContent : ""); });
        var fallback = task + (hosts.length === 1 ? " on " + hosts[0] : hosts.length > 1 ? " on " + hosts.length + " devices" : "");
        prev.textContent = label || fallback || "–";
        note.textContent = label ? "Your label. The task and the device still show under it. It isn't signed: mmp-approve doesn't show it."
          : "No label: named from the task and the device.";
      };
      lf2.addEventListener("input", listed); lf2.addEventListener("change", listed);
      listed();
    }

    // The task form (builder): a parameter row shows the limit fields of its kind, and the task ID is suggested
    // from the name while the ID is still empty.
    document.querySelectorAll("select[data-param-kind]").forEach(function (sel) {
      var fs = sel.closest("fieldset.param");
      if (!fs) return;
      sel.addEventListener("change", function () { fs.setAttribute("data-kind", sel.value); });
    });
    var tid = document.querySelector("input[data-suggest-from]");
    if (tid && !tid.value) {
      var src = document.getElementById(tid.getAttribute("data-suggest-from")), touched = false;
      tid.addEventListener("input", function () { touched = true; });
      if (src) src.addEventListener("input", function () {
        if (touched) return;
        tid.value = src.value.toLowerCase().replace(/[^a-z0-9]+/g, ".").replace(/^\.+|\.+$/g, "").slice(0, 64);
      });
    }

    document.querySelectorAll("form[data-confirm]").forEach(function (f) {
      f.addEventListener("submit", function (e) {
        if (!window.confirm(f.getAttribute("data-confirm"))) e.preventDefault();
      });
    });
  });
})();
