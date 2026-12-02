{#
 # Copyright (C) 2026 Convergent Cloud Computing — BSD 2-Clause (see the plugin's PHP files)
 # Texts come from OPNsense\Kashef\Texts (English, French, German), chosen from the GUI language.
 #}
<script>
    $(document).ready(function () {
        var K = {{ kjson }};
        mapDataToFormUI({'frm_settings': "/api/kashef/settings/get"}).done(function () {
            formatTokenizersUI();
            $('.selectpicker').selectpicker('refresh');
        });
        $("#saveAct").click(function () {
            saveFormToEndpoint("/api/kashef/settings/set", 'frm_settings', function () {
                $("#saveAct_progress").removeClass("fa fa-spinner fa-pulse");
                keyInfo();
            }, true);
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
        function privacyLink() {
            var srv = ($("#kashef\\.server").val() || "https://kashef.convergent.tn").replace(/\/$/, "");
            $("#kashef_privacy").attr("href", srv + "/privacy");
        }

        // ---- prepare, review, send, follow
        var sha = null;
        function showStatus(data) {
            var box = $("#kashef_status").empty();
            if (data.error) {
                box.append($("<div class='alert alert-danger'>").text(errText(data)));
                return;
            }
            if (!data.status || data.status === "none") { return; }
            box.append($("<p>").text(K.analysis + " " + (data.id || "") + ": " + data.status));
            if (data.status === "done") {
                if (data.score !== undefined && data.score !== null) {
                    box.append($("<p>").text(K.score + ": " + data.score + "/100 (" + data.grade + ")"
                        + ((data.alerts || []).length ? " — " + K.urgent : "")));
                }
                box.append($("<a class='btn btn-primary'>").attr("href", "/api/kashef/service/report").text(K.download));
            } else if (data.status === "queued" || data.status === "running") {
                setTimeout(poll, 5000);
            }
        }
        function poll() { ajaxGet("/api/kashef/service/status", {}, showStatus); }

        $("#prepareAct").click(function () {
            $("#prepare_progress").addClass("fa fa-spinner fa-pulse");
            ajaxCall("/api/kashef/service/prepare", {}, function (data) {
                $("#prepare_progress").removeClass("fa fa-spinner fa-pulse");
                if (data.error) { showStatus(data); return; }
                sha = data.sha256;
                $("#kashef_sha").text(data.sha256);
                $("#kashef_size").text(data.size);
                var ul = $("#kashef_removed").empty();
                $.each(data.removed || {}, function (k, v) { ul.append($("<li>").text(k + ": " + v)); });
                $("#kashef_preview").val(data.preview);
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
                showStatus(data);
                if (!data.error) { setTimeout(poll, 3000); }
            });
        });
        $("#deleteAct").click(function () {
            ajaxCall("/api/kashef/service/delete", {}, function (data) {
                $("#kashef_status").empty().append($("<p>").text(K.deleted));
            });
        });
        keyInfo();
        poll();
    });
</script>

<div class="content-box" style="padding-bottom: 1.5em;">
    {{ partial("layout_partials/base_form", ['fields': settings, 'id': 'frm_settings']) }}
    <div class="col-md-12">
        <button class="btn btn-primary" id="saveAct" type="button"><b>{{ k['save'] }}</b> <i id="saveAct_progress"></i></button>
    </div>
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
    <button class="btn btn-default" id="prepareAct" type="button">{{ k['prepare'] }} <i id="prepare_progress"></i></button>
    <button class="btn btn-default" id="deleteAct" type="button">{{ k['delete'] }}</button>

    <div id="kashef_review" style="display:none; margin-top:1em;">
        <p>{{ k['sha'] }}: <code id="kashef_sha"></code> — <span id="kashef_size"></span> {{ k['bytes'] }}</p>
        <p>{{ k['removed'] }}:</p>
        <ul id="kashef_removed"></ul>
        <textarea id="kashef_preview" readonly rows="18" style="width:100%; font-family:monospace; font-size:12px;"></textarea>
        <div class="checkbox"><label><input type="checkbox" id="kashef_reviewed"> {{ k['reviewed'] }}</label></div>
        <button class="btn btn-primary" id="sendAct" type="button" disabled>{{ k['send'] }} <i id="send_progress"></i></button>
    </div>
    <div id="kashef_status" style="margin-top:1em;"></div>
</div>
<p class="text-muted" style="margin-top:.5em; font-size:12px">{{ k['version'] }} : os-kashef {{ kversion }}</p>
