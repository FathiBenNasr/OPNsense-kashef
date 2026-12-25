{#
 # Copyright (C) 2026 Convergent Cloud Computing — BSD 2-Clause (see the plugin's PHP files)
 # Texts come from OPNsense\Kashef\Texts (English, French, German, Spanish, Italian), chosen from the GUI language.
 #}
<script>
    $(document).ready(function () {
        var K = {{ kjson }};
        mapDataToFormUI({'frm_settings': "/api/kashef/settings/get"}).done(function () {
            formatTokenizersUI();
            $('.selectpicker').selectpicker('refresh');
            zenState();
        });
        $("#saveAct").click(function () {
            saveFormToEndpoint("/api/kashef/settings/set", 'frm_settings', function () {
                $("#saveAct_progress").removeClass("fa fa-spinner fa-pulse");
                keyInfo();
                zenState();
            }, true);
        });

        // ---- Zenarmor: offered only where it is installed, off until the administrator chooses it
        var zenInstalled = false;
        function zenState() {
            var on = $("#kashef\\.zenarmor").prop("checked");
            $("#row_kashef\\.zenarmor").toggle(zenInstalled);
            $("#kashef_zenoffer").toggle(zenInstalled && !on);
            $("#kashef_zenon").toggle(zenInstalled && on);
        }
        $("#zenAct").click(function () {
            ajaxCall("/api/kashef/settings/set", {"kashef": {"zenarmor": "1"}}, function (data) {
                if (data.result !== "saved") { showError({"error": data.error || data.result || "?"}); return; }
                $("#kashef\\.zenarmor").prop("checked", true);
                $("#kashef_review").hide();                      // a copy prepared before does not hold them
                zenState();
            });
        });

        // ---- API key: requested from here, saved by the server side of this page, never shown
        var keyTimer = null;
        function errText(data) {
            return K["err_" + (data.code || "")] || (data.error + (data.detail ? " — " + data.detail : ""));
        }
        function keyState(data) {
            var box = $("#kashef_keystate").empty();
            if (data.error) { box.append($("<div class='alert alert-danger'>").text(errText(data))); return; }
            if (!data.status || data.status === "none") { return; }
            box.append($("<p>").text(K.key_request + ": " + (K["st_" + data.status] || data.status)));
            if (data.status === "issued") {
                clearInterval(keyTimer);
                $("#kashef_keyform").hide();
                $("#kashef_keyok").show();
                mapDataToFormUI({'frm_settings': "/api/kashef/settings/get"});
            } else if (["rejected", "expired", "claimed"].indexOf(data.status) >= 0) {
                clearInterval(keyTimer);
                $("#kashef_keyform").show();
            }
        }
        function keyCheck() { ajaxCall("/api/kashef/service/keystatus", {}, keyState); }
        function keyInfo() {
            ajaxGet("/api/kashef/service/info", {}, function (data) {
                zenInstalled = data.zenarmor === true;
                zenState();
                if (data.has_key) { $("#kashef_keyok").show(); $("#kashef_keybox").hide(); return; }
                $("#kashef_keyok").hide();
                $("#kashef_keybox").show();
                privacyLink();
                if (data.email && !$("#kashef_email").val()) { $("#kashef_email").val(data.email); }
                if (data.request) {
                    $("#kashef_keyform").hide();
                    keyCheck();
                    if (!keyTimer) { keyTimer = setInterval(keyCheck, 60000); }
                }
            });
        }
        $("#kashef_consent").change(function () { $("#keyRequestAct").prop("disabled", !this.checked); });
        $("#keyRequestAct").click(function () {
            $("#keyreq_progress").addClass("fa fa-spinner fa-pulse");
            ajaxCall("/api/kashef/service/keyrequest", {
                "email": $("#kashef_email").val(), "name": $("#kashef_name").val(), "org": $("#kashef_org").val(),
                "consent": $("#kashef_consent").prop("checked") ? "1" : "0"
            }, function (data) {
                $("#keyreq_progress").removeClass("fa fa-spinner fa-pulse");
                if (data.error) { keyState(data); return; }
                $("#kashef_keyform").hide();
                $("#kashef_keystate").empty().append($("<p class='alert alert-info'>")
                    .text(K.requested.replace("{h}", data.verify_hours || 48)));
                if (!keyTimer) { keyTimer = setInterval(keyCheck, 60000); }
            });
        });
        $("#keyCheckAct").click(keyCheck);

        // Raqib enrolment (0.13.0)
        var enrolTimer = null;
        function enrolShow(d) {
            var box = $("#kashef_enrolstate").empty(), st = d.status || "none";
            $("#enrol_progress").removeClass("fa fa-spinner fa-pulse");
            if (d.error) { box.append($("<p class='alert alert-danger'>").text(d.error)); }
            if (st === "none") { $("#enrolAct").show(); $("#enrolCheckAct, #enrolForgetAct").hide(); return; }
            if (st === "enrolled") {
                $("#enrolAct, #enrolCheckAct, #enrolForgetAct").hide();
                box.append($("<p>").text(K.en_cn + " ").append($("<code>").text(d.cn)));
                if (d.until) { box.append($("<p>").text(K.en_until + " " + d.until)); }
                box.append($("<p class='alert alert-success'>").text(K.en_st_enrolled));
                return;
            }
            $("#enrolAct").hide();
            $("#enrolCheckAct").toggle(st !== "installed");
            $("#enrolForgetAct").show();
            if (d.cn) {
                box.append($("<p>").text(K.en_cn + " ").append($("<code>").text(d.cn)));
                box.append($("<p>").text(K.en_fp + " ").append($("<code>").text(d.fingerprint)));
            }
            var msg = K["en_st_" + st] || st;
            box.append($("<p class='alert " + (st === "installed" ? "alert-success" : st === "refused" ||
                st === "install_failed" ? "alert-danger" : "alert-info") + "'>").text(msg));
            if (["pending", "approved", "signed"].indexOf(st) >= 0) {
                if (!enrolTimer) { enrolTimer = setInterval(enrolCheck, 60000); }
            } else if (enrolTimer) { clearInterval(enrolTimer); enrolTimer = null; }
        }
        function enrolCheck() { ajaxCall("/api/kashef/service/enrolstatus", {}, enrolShow); }
        $("#enrolAct").click(function () {
            if (!window.confirm(K.en_confirm)) { return; }
            $("#enrol_progress").addClass("fa fa-spinner fa-pulse");
            ajaxCall("/api/kashef/service/enrol", {"confirm": "1"}, enrolShow);
        });
        $("#enrolCheckAct").click(enrolCheck);
        $("#enrolForgetAct").click(function () {
            if (!window.confirm(K.en_forget_confirm)) { return; }
            ajaxCall("/api/kashef/service/enrolforget", {"confirm": "1"}, enrolShow);
        });
        enrolCheck();
        function privacyLink() {
            var srv = ($("#kashef\\.server").val() || "https://kashef.convergent.tn").replace(/\/$/, "");
            $("#kashef_privacy").attr("href", srv + "/privacy");
        }

        // ---- prepare, review, send, follow
        var sha = null;
        // one line per analysis sent: its own colour-coded status, download and delete buttons
        var LABEL = {"queued": "label-default", "running": "label-info", "done": "label-success", "failed": "label-danger"};
        function showError(data) {
            $("#kashef_status").empty().append($("<div class='alert alert-danger'>").text(errText(data)));
        }
        function showStatus(data) {
            if (data.error) { showError(data); return; }
            $("#kashef_status").empty();
            var ticked = picked();                               // the list is redrawn while an analysis runs
            var rows = $("#kashef_reports tbody").empty(), pending = false;
            $.each(data.analyses || [], function (i, a) {
                var sent = a.sent ? new Date(a.sent * 1000).toLocaleString() : "";
                var st = $("<span class='label'>").addClass(LABEL[a.status] || "label-warning")
                    .text(K["an_" + a.status] || a.status);
                var score = (a.score !== undefined && a.score !== null)
                    ? a.score + "/100 (" + a.grade + ")" + ((a.alerts || []).length ? " — " + K.urgent : "") : "";
                var acts = $("<td>");
                // same buttons and icons as the OPNsense grids (opnsense_bootgrid.js): text in the tooltip
                if (a.report) {
                    acts.append($("<a class='btn btn-xs btn-default bootgrid-tooltip'>")
                        .attr("href", "/api/kashef/service/report?id=" + encodeURIComponent(a.id))
                        .attr("title", K.download).attr("aria-label", K.download)
                        .append($("<span class='fa fa-fw fa-cloud-download'>")), " ");
                }
                acts.append($("<button type='button' class='btn btn-xs btn-default bootgrid-tooltip kashef-del'>")
                    .attr("data-id", a.id).attr("title", K.delete).attr("aria-label", K.delete)
                    .append($("<span class='fa fa-fw fa-trash-o'>")));
                var box = $("<input type='checkbox' class='kashef-pick'>").val(a.id)
                    .attr("aria-label", K.select + " " + a.id).prop("checked", ticked.indexOf(a.id) >= 0);
                rows.append($("<tr>").append($("<td>").append(box), $("<td>").text(sent), $("<td>").append($("<code>").text(a.id)),
                    $("<td>").append(st), $("<td>").text(score), acts));
                if (a.status === "queued" || a.status === "running") { pending = true; }
            });
            rows.find(".bootgrid-tooltip").tooltip({container: "body"});
            pickState();
            $("#kashef_reports").toggle((data.analyses || []).length > 0);
            $("#kashef_none").toggle((data.analyses || []).length === 0);
            if (pending) { setTimeout(poll, 5000); }
        }
        // selection, as in the OPNsense grids: one line, all lines, one button for the selected ones
        function picked() {
            return $("#kashef_reports .kashef-pick:checked").map(function () { return this.value; }).get();
        }
        function pickState() {
            var n = picked().length, all = $("#kashef_reports .kashef-pick").length;
            $("#kashef_pickall").prop("checked", n > 0 && n === all).prop("indeterminate", n > 0 && n < all);
            $("#kashef_delsel").prop("disabled", n === 0);
        }
        $("#kashef_reports").on("change", ".kashef-pick", pickState);
        $("#kashef_pickall").change(function () {
            $("#kashef_reports .kashef-pick").prop("checked", this.checked);
            pickState();
        });
        $("#kashef_delsel").click(function () {
            var ids = picked();
            if (!ids.length || !window.confirm(K.delete_sel_confirm.replace("{n}", ids.length))) { return; }
            $(this).prop("disabled", true);
            ajaxCall("/api/kashef/service/delete", {"id": ids.join(",")}, function (data) {
                $("#kashef_reports .kashef-pick").prop("checked", false);
                ajaxGet("/api/kashef/service/status", {}, function (st) {
                    showStatus(st);
                    if (data.error) { showError(data); }
                    if ((data.failed || []).length) {
                        showError({"error": K.delete_failed.replace("{n}", data.failed.length)});
                    }
                });
            });
        });
        function poll() { ajaxGet("/api/kashef/service/status", {}, showStatus); }
        $("#kashef_reports").on("click", ".kashef-del", function () {
            var id = $(this).attr("data-id");
            if (!window.confirm(K.delete_confirm.replace("{id}", id))) { return; }
            ajaxCall("/api/kashef/service/delete", {"id": id}, function (data) {
                if (data.error) { showError(data); return; }
                poll();
            });
        });

        $("#prepareAct").click(function () {
            $("#prepare_progress").addClass("fa fa-spinner fa-pulse");
            ajaxCall("/api/kashef/service/prepare", {}, function (data) {
                $("#prepare_progress").removeClass("fa fa-spinner fa-pulse");
                if (data.error) { showError(data); return; }
                sha = data.sha256;
                $("#kashef_sha").text(data.sha256);
                $("#kashef_size").text(data.size);
                var ul = $("#kashef_removed").empty();
                $.each(data.removed || {}, function (k, v) { ul.append($("<li>").text(k + ": " + v)); });
                $("#kashef_preview").val(data.preview);
                $("#kashef_zenbox").toggle(!!data.zenarmor);
                $("#kashef_zentitle").text(data.zenarmor ? K.z_preview.replace("{n}", data.zenarmor.policies) : "");
                $("#kashef_zenpreview").val(data.zenarmor ? data.zenarmor.preview : "");
                $("#kashef_reviewed").prop("checked", false);
                $("#kashef_review").show();
            });
        });
        $("#kashef_reviewed").change(function () { $("#sendAct").prop("disabled", !this.checked); });
        $("#sendAct").click(function () {
            if (!sha || !$("#kashef_reviewed").prop("checked")) { return; }
            $("#send_progress").addClass("fa fa-spinner fa-pulse");
            ajaxCall("/api/kashef/service/send", {"sha256": sha, "reviewed": "1"}, function (data) {
                $("#send_progress").removeClass("fa fa-spinner fa-pulse");
                $("#kashef_review").hide();
                if (data.error) { showError(data); return; }
                poll();
            });
        });
        // ---- watch-on-change: alert when the score went down, keep or go back
        function watchState() {
            ajaxGet("/api/kashef/service/watchstate", {}, function (w) {
                var box = $("#kashef_watchbox").empty();
                if (w.error && !w.hasOwnProperty("watch")) { box.append($("<div class='alert alert-danger'>").text(errText(w))); return; }
                if (!w.watch) { box.append($("<p class='text-muted'>").text(K.w_off)); return; }
                if (w.alert) {
                    var al = $("<div class='alert alert-warning'>").append($("<p>").append($("<b>")
                        .text(K.w_alert.replace("{b}", w.alert.before).replace("{a}", w.alert.after))));
                    if (w.alert.notify === "sent") { al.append($("<p>").text(K.w_mail_sent)); }
                    if (w.alert.notify === "no_address") { al.append($("<p>").text(K.w_mail_no_address)); }
                    if ((w.changes || []).length) {
                        al.append($("<p>").text(K.w_changes));
                        var ul = $("<ul style='font-family:monospace; font-size:12px'>");
                        $.each(w.changes, function (i, c) {
                            ul.append($("<li>").text(c.path + ": " + (c.before === null ? "∅" : c.before) + " → " +
                                (c.after === null ? "∅" : c.after)));
                        });
                        al.append(ul);
                        if (w.changes_total > w.changes.length) {
                            al.append($("<p>").text(K.w_more.replace("{n}", w.changes_total - w.changes.length)));
                        }
                    }
                    al.append($("<button type='button' class='btn btn-default' id='keepAct'>").text(K.w_keep), " ",
                        $("<button type='button' class='btn btn-danger' id='revertAct'>").text(K.w_revert));
                    box.append(al);
                }
                if (w.last_time) {
                    box.append($("<p>").text(K.w_last + " " + new Date(w.last_time * 1000).toLocaleString() +
                        (w.last_id ? " — " + w.last_id : "")));
                } else {
                    box.append($("<p class='text-muted'>").text(K.w_none));
                }
                if (w.error) { box.append($("<p class='text-danger'>").text(K.w_error + " " + w.error)); }
            });
        }
        $("#kashef_watchbox").on("click", "#keepAct", function () {
            if (!window.confirm(K.w_keep_confirm)) { return; }
            ajaxCall("/api/kashef/service/keep", {"confirm": "1"}, function (data) {
                if (data.error) { showError(data); }
                watchState();
            });
        });
        $("#kashef_watchbox").on("click", "#revertAct", function () {
            if (!window.confirm(K.w_revert_confirm)) { return; }
            ajaxCall("/api/kashef/service/revert", {"confirm": "1"}, function (data) {
                if (data.error) { showError(data); return; }
                $("#kashef_watchbox").empty().append($("<div class='alert alert-info'>").text(K.w_reverted));
            });
        });
        // ---- settings recommended by Kashef: logging for Raqib and Zenarmor, in one section with one button.
        // Shown only to who holds the privilege; nothing ticked beforehand. Each group has its own API.
        var REC = [{api: "visibility", k: "v_"}, {api: "zenarmor", k: "z_"}];
        function recRows(g, d, tb) {
            var off = 0;
            $.each(d.items, function (i, x) {
                var help = (K[g.k + x.id + "_help"] || "").replace("{n}", x.count);
                var name = $("<td>").append($("<b>").text(K[g.k + x.id]), $("<br>"), $("<small class='text-muted'>").text(help));
                if (g.api === "visibility" && x.id === "ids" && (x.count === 0 || d.norules)) {
                    name.append($("<br>"), $("<small class='text-danger'>").text(K.v_ids_norules));
                }
                if (g.api === "zenarmor" && x.managed) {
                    name.append($("<br>"), $("<small class='text-warning'>").text(K.z_managed.replace("{n}", x.managed)));
                }
                var act = $("<td>");
                if (x.state === "off" && x.blocked) {          // the licence or the setup does not allow it: greyed
                    act.append($("<input type='checkbox' disabled>").attr("aria-label", K[g.k + x.id]));
                    name.addClass("text-muted").append($("<br>"), $("<small>").text(K["z_blocked_" + x.blocked]));
                } else if (x.state === "off") {
                    off += 1;
                    act.append($("<input type='checkbox' class='kashef-rec'>").val(x.id).attr("data-api", g.api)
                        .attr("data-personal", x.personal ? "1" : "0").attr("aria-label", K[g.k + x.id]));
                }
                var on = x.state === "on";
                tb.append($("<tr>").append(act, name, $("<td>").append($("<span class='label'>")
                    .addClass(on ? "label-success" : "label-warning")
                    .text(g.api === "visibility" ? (on ? K.v_on : K.v_off) : (on ? K.z_on : K.z_off)))));
            });
            return off;
        }
        function recState(note) {
            var got = {}, left = REC.length;
            $.each(REC, function (i, g) {
                ajaxGet("/api/kashef/" + g.api + "/get", {}, function (d, status) {
                    got[g.api] = status === "success" && d && d.items ? d : null;
                    left -= 1;
                    if (left === 0) { recDraw(got, note); }
                });
            });
        }
        function recDraw(got, note) {
            var vis = got.visibility, zen = got.zenarmor && got.zenarmor.zenarmor ? got.zenarmor : null;
            if (!vis && !zen) { return; }
            $("#kashef_visibility").show();
            var box = $("#kashef_visbox").empty(), off = 0, undo = false;
            if (note) { box.append(note); }
            if (vis) {
                box.append($("<h3>").text(K.v_title));
                if (!vis.raqib) {
                    box.append($("<p class='text-muted'>").text(K.v_notclient));
                } else {
                    var tb = $("<tbody>"), n = recRows(REC[0], vis, tb);
                    off += n;
                    box.append($("<p>").text(n ? K.v_lead : K.v_all),
                        $("<table class='table table-condensed table-striped'>").append(tb));
                }
                undo = undo || (vis.undo || []).length > 0;
            }
            if (zen) {
                var zb = $("<tbody>"), m = recRows(REC[1], zen, zb);
                off += m;
                box.append($("<h3>").text(K.z_head));
                if (!m) { box.append($("<p>").text(K.z_all)); }
                box.append($("<table class='table table-condensed table-striped'>").append(zb));
                undo = undo || (zen.undo || []).length > 0;
            }
            if (off) {
                box.append($("<button type='button' class='btn btn-primary' id='recApply' disabled>").text(K.v_apply), " ");
            }
            if (undo) {
                box.append($("<button type='button' class='btn btn-default' id='recUndo'>").text(K.v_undo));
            }
        }
        // runs the calls one after the other (both touch the configuration), then one message for all
        function recRun(calls) {
            var errors = [], failed = [], i = 0;
            function next() {
                if (i >= calls.length) {
                    var bad = errors.length || failed.length;
                    recState($("<div class='alert'>").addClass(bad ? "alert-danger" : "alert-info")
                        .text(errors.length ? errors.join(" ") : (failed.length ? K.v_partial + " " + failed.join(", ") : K.v_done)));
                    return;
                }
                var c = calls[i++];
                ajaxCall(c.url, c.data, function (data) {
                    data = data || {};
                    if (data.error) { errors.push(data.error); }
                    $.each(data.failed || [], function (j, x) { failed.push(c.k ? (K[c.k + x] || x) : x); });
                    next();
                });
            }
            next();
        }
        $("#kashef_visbox").on("change", ".kashef-rec", function () {
            $("#recApply").prop("disabled", $(".kashef-rec:checked").length === 0);
        });
        $("#kashef_visbox").on("click", "#recApply", function () {
            var sel = $(".kashef-rec:checked"), vis = sel.filter("[data-api=visibility]"), zen = sel.filter("[data-api=zenarmor]");
            var personal = vis.filter("[data-personal=1]").length > 0, zpersonal = zen.filter("[data-personal=1]").length > 0;
            var names = sel.map(function () {
                return "- " + K[($(this).attr("data-api") === "zenarmor" ? "z_" : "v_") + this.value];
            }).get().join("\n");
            var ask = K.v_confirm + (zen.length ? "\n" + K.z_confirm : "") + "\n\n" + names;
            if (!sel.length || !window.confirm(ask)) { return; }
            if (personal && !window.confirm(K.v_confirm_dns)) { return; }
            if (zpersonal && !window.confirm(K.z_confirm_stream)) { return; }
            $(this).prop("disabled", true);
            var calls = [], ids = function (x) { return x.map(function () { return this.value; }).get().join(","); };
            if (vis.length) {
                calls.push({url: "/api/kashef/visibility/apply", k: "",
                    data: {"confirm": "1", "personal": personal ? "1" : "0", "items": ids(vis)}});
            }
            if (zen.length) {
                calls.push({url: "/api/kashef/zenarmor/apply", k: "z_",
                    data: {"confirm": "1", "personal": zpersonal ? "1" : "0", "items": ids(zen)}});
            }
            recRun(calls);
        });
        $("#kashef_visbox").on("click", "#recUndo", function () {
            if (!window.confirm(K.v_undo_confirm)) { return; }
            $(this).prop("disabled", true);
            recRun([{url: "/api/kashef/visibility/undo", k: "", data: {"confirm": "1"}},
                {url: "/api/kashef/zenarmor/undo", k: "z_", data: {"confirm": "1"}}]);
        });
        // ---- rule changes proposed by Kashef (0.12.0): own privilege; the firewall checks, backs up, rolls back
        var rcTimer = null, rcWait = 120;
        function rcMsg(cls, text) { return $("<div class='alert'>").addClass(cls).text(text); }
        function rcState(note) {
            ajaxGet("/api/kashef/rules/get", {}, function (d, status) {
                if (status !== "success" || !d || !d.changes) { return; }
                $("#kashef_rules").show();
                rcDraw(d, note);
            });
        }
        function rcDraw(d, note) {
            var box = $("#kashef_rulesbox").empty();
            clearInterval(rcTimer);
            rcWait = d.wait;
            box.append($("<p>").text(K.rc_intro.replace("{n}", d.wait)));
            if (note) { box.append(note); }
            if (d.rolledback && !note) { box.append(rcMsg("alert-warning", K.rc_rolledback)); }
            if (d.pending) {
                var left = d.pending.left, msg = $("<p>");
                var tick = function () { msg.text(K.rc_pending.replace("{n}", left)); };
                tick();
                rcTimer = setInterval(function () {
                    left -= 1;
                    if (left < 0) { clearInterval(rcTimer); rcState(); return; }
                    tick();
                }, 1000);
                box.append($("<div class='alert alert-warning'>").append(msg,
                    $("<button type='button' class='btn btn-primary' id='rcKeep'>").text(K.rc_keep), " ",
                    $("<button type='button' class='btn btn-default' id='rcBack'>").text(K.rc_rollback)));
                return;
            }
            box.append($("<button type='button' class='btn btn-default' id='rcFetch'>").text(K.rc_fetch));
            if (d.analysed_at) { box.append(" ", $("<small class='text-muted'>").text(K.rc_fetched.replace("{d}", d.analysed_at))); }
            if (!d.changes.length) {
                if (d.fetched) { box.append($("<p class='text-muted' style='margin-top:1em'>").text(K.rc_none)); }
            } else {
                var tb = $("<tbody>"), ok = 0;
                $.each(d.changes, function (i, c) {
                    var act = $("<td>"), st = $("<td>");
                    if (c.state === "ok") {
                        ok += 1;
                        act.append($("<input type='checkbox' class='kashef-rc'>").val(c.uuid)
                            .attr("aria-label", K["rc_op_" + c.op] + " " + (c.description || c.uuid)));
                    } else {
                        st.append($("<small>").addClass(c.state === "done" ? "text-success" : "text-warning")
                            .text(K["rc_state_" + c.state] || c.state));
                    }
                    tb.append($("<tr>").append(act,
                        $("<td>").append($("<b>").text(c.description || c.uuid), $("<br>"),
                            $("<small class='text-muted'>").text(c.interface + " · " + c.action)),
                        $("<td>").append($("<span class='label label-default'>").text(K["rc_op_" + c.op]), " ",
                            $("<small>").text(K["rc_why_" + c.why] || "")),
                        $("<td>").append($("<small>").text(c.title)), st));
                });
                box.append($("<table class='table table-condensed table-striped' style='margin-top:1em'>").append(
                    $("<thead>").append($("<tr>").append($("<th>"), $("<th>").text(K.rc_col_rule),
                        $("<th>").text(K.rc_col_change), $("<th>").text(K.rc_col_finding), $("<th>"))), tb));
                if (ok) { box.append($("<button type='button' class='btn btn-primary' id='rcApply' disabled>").text(K.rc_apply), " "); }
            }
            if (d.undo) { box.append($("<button type='button' class='btn btn-default' id='rcUndo'>").text(K.rc_undo)); }
        }
        function rcCall(url, data, ok) {
            ajaxCall(url, data, function (r) {
                r = r || {};
                rcState(r.error ? rcMsg("alert-danger", r.error) : (ok ? rcMsg("alert-info", ok) : null));
            });
        }
        $("#kashef_rulesbox").on("change", ".kashef-rc", function () {
            $("#rcApply").prop("disabled", $(".kashef-rc:checked").length === 0);
        });
        $("#kashef_rulesbox").on("click", "#rcFetch", function () {
            $(this).prop("disabled", true);
            rcCall("/api/kashef/rules/fetch", {}, null);
        });
        $("#kashef_rulesbox").on("click", "#rcApply", function () {
            var ids = $(".kashef-rc:checked").map(function () { return this.value; }).get();
            if (!ids.length || !window.confirm(K.rc_ask.replace("{n}", rcWait))) { return; }
            $(this).prop("disabled", true);
            rcCall("/api/kashef/rules/apply", {"confirm": "1", "items": ids.join(",")}, null);
        });
        $("#kashef_rulesbox").on("click", "#rcKeep", function () {
            $(this).prop("disabled", true);
            rcCall("/api/kashef/rules/confirm", {"confirm": "1"}, K.rc_kept);
        });
        $("#kashef_rulesbox").on("click", "#rcBack", function () {
            $(this).prop("disabled", true);
            rcCall("/api/kashef/rules/rollback", {"confirm": "1"}, K.rc_rolledback);
        });
        $("#kashef_rulesbox").on("click", "#rcUndo", function () {
            if (!window.confirm(K.rc_undo_ask)) { return; }
            $(this).prop("disabled", true);
            rcCall("/api/kashef/rules/undo", {"confirm": "1"}, K.rc_undone);
        });
        rcState();
        recState();
        keyInfo();
        poll();
        watchState();
    });
</script>

<div class="content-box" style="padding-bottom: 1.5em;">
    {{ partial("layout_partials/base_form", ['fields': settings, 'id': 'frm_settings']) }}
    <div class="col-md-12">
        <button class="btn btn-primary" id="saveAct" type="button"><b>{{ k['save'] }}</b> <i id="saveAct_progress"></i></button>
    </div>
</div>

<div class="content-box" style="padding: 1em;">
    <h2 style="margin-top:0">{{ k['w_title'] }}</h2>
    <div id="kashef_watchbox"></div>
</div>

<div class="content-box" style="padding: 1em;">
    <h2 style="margin-top:0">{{ k['key_title'] }}</h2>
    <p id="kashef_keyok" style="display:none">{{ k['key_ok'] }}</p>
    <div id="kashef_keybox" style="display:none">
        <p>{{ k['key_none'] }}</p>
        <div id="kashef_keyform" style="max-width:640px">
            <div class="form-group"><label for="kashef_email">{{ k['email'] }}</label>
                <input type="email" class="form-control" id="kashef_email" maxlength="254">
                <small class="text-muted">{{ k['email_help'] }}</small></div>
            <div class="form-group"><label for="kashef_name">{{ k['name'] }}</label>
                <input type="text" class="form-control" id="kashef_name" maxlength="100"></div>
            <div class="form-group"><label for="kashef_org">{{ k['org'] }}</label>
                <input type="text" class="form-control" id="kashef_org" maxlength="120"></div>
            <div class="checkbox"><label><input type="checkbox" id="kashef_consent"> {{ k['consent'] }}</label>
                — <a id="kashef_privacy" target="_blank" rel="noopener noreferrer">{{ k['privacy'] }}</a></div>
            <button class="btn btn-primary" id="keyRequestAct" type="button" disabled>{{ k['request'] }} <i id="keyreq_progress"></i></button>
        </div>
        <div id="kashef_keystate" style="margin-top:1em;"></div>
        <button class="btn btn-default" id="keyCheckAct" type="button">{{ k['check'] }}</button>
    </div>
</div>

<div class="content-box" style="padding: 1em;">
    <p>{{ k['intro'] }}</p>
    <div id="kashef_zenoffer" class="alert alert-info" style="display:none">
        <p>{{ k['z_offer'] }}</p>
        <p><small>{{ k['f_zenarmor_help'] }}</small></p>
        <button class="btn btn-default" id="zenAct" type="button">{{ k['f_zenarmor'] }}</button>
    </div>
    <p id="kashef_zenon" style="display:none">{{ k['z_on'] }}</p>
    <button class="btn btn-default" id="prepareAct" type="button">{{ k['prepare'] }} <i id="prepare_progress"></i></button>

    <div id="kashef_review" style="display:none; margin-top:1em;">
        <p>{{ k['sha'] }}: <code id="kashef_sha"></code> — <span id="kashef_size"></span> {{ k['bytes'] }}</p>
        <p>{{ k['removed'] }}:</p>
        <ul id="kashef_removed"></ul>
        <textarea id="kashef_preview" readonly rows="18" style="width:100%; font-family:monospace; font-size:12px;"></textarea>
        <div id="kashef_zenbox" style="display:none; margin-top:1em;">
            <p id="kashef_zentitle"></p>
            <textarea id="kashef_zenpreview" readonly rows="12" aria-labelledby="kashef_zentitle" style="width:100%; font-family:monospace; font-size:12px;"></textarea>
        </div>
        <div class="checkbox"><label><input type="checkbox" id="kashef_reviewed"> {{ k['reviewed'] }}</label></div>
        <button class="btn btn-primary" id="sendAct" type="button" disabled>{{ k['send'] }} <i id="send_progress"></i></button>
    </div>
    <div id="kashef_status" style="margin-top:1em;"></div>
</div>

<div class="content-box" style="padding: 1em;">
    <h3>{{ k['reports'] }}</h3>
    <p id="kashef_none" class="text-muted">{{ k['no_reports'] }}</p>
    <table id="kashef_reports" class="table table-condensed table-striped" style="display:none">
        <thead><tr><th style="width:2em"><input type="checkbox" id="kashef_pickall" aria-label="{{ k['select_all'] }}"></th>
            <th>{{ k['col_sent'] }}</th><th>{{ k['analysis'] }}</th><th>{{ k['col_status'] }}</th>
            <th>{{ k['score'] }}</th><th></th></tr></thead>
        <tbody></tbody>
        <tfoot><tr><td colspan="5"></td><td><button type="button" class="btn btn-xs btn-default" id="kashef_delsel" disabled
            title="{{ k['delete_sel'] }}" aria-label="{{ k['delete_sel'] }}"><span class="fa fa-fw fa-trash-o"></span></button></td></tr></tfoot>
    </table>
</div>

<div class="content-box" id="kashef_enrol" style="padding: 1em;">
    <h2 style="margin-top:0">{{ k['en_title'] }}</h2>
    <p>{{ k['en_intro'] }}</p>
    <div id="kashef_enrolstate" aria-live="polite"></div>
    <button class="btn btn-primary" id="enrolAct" type="button">{{ k['en_start'] }} <i id="enrol_progress"></i></button>
    <button class="btn btn-default" id="enrolCheckAct" type="button" style="display:none">{{ k['en_check'] }}</button>
    <button class="btn btn-default" id="enrolForgetAct" type="button" style="display:none">{{ k['en_forget'] }}</button>
</div>

<div class="content-box" id="kashef_visibility" style="padding: 1em; display:none">
    <h2 style="margin-top:0">{{ k['r_title'] }}</h2>
    <p>{{ k['r_intro'] }}</p>
    <div id="kashef_visbox"></div>
</div>
<div class="content-box" id="kashef_rules" style="padding: 1em; display:none">
    <h2 style="margin-top:0">{{ k['rc_title'] }}</h2>
    <div id="kashef_rulesbox"></div>
</div>
<p class="text-muted" style="margin-top:.5em; font-size:12px">{{ k['version'] }} os-kashef {{ kversion }}</p>
