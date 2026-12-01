{#
 # Copyright (C) 2026 Convergent Cloud Computing — BSD 2-Clause (see the plugin's PHP files)
 #}
<script>
    $(document).ready(function () {
        mapDataToFormUI({'frm_settings': "/api/kashef/settings/get"}).done(function () {
            formatTokenizersUI();
            $('.selectpicker').selectpicker('refresh');
        });
        $("#saveAct").click(function () {
            saveFormToEndpoint("/api/kashef/settings/set", 'frm_settings', function () {
                $("#saveAct_progress").removeClass("fa fa-spinner fa-pulse");
            }, true);
        });

        var sha = null;
        function showStatus(data) {
            var box = $("#kashef_status").empty();
            if (data.error) {
                box.append($("<div class='alert alert-danger'>").text(data.error + (data.detail ? " — " + data.detail : "")));
                return;
            }
            if (!data.status || data.status === "none") { return; }
            var line = $("<p>").text("{{ lang._('Analysis') }} " + (data.id || "") + ": " + data.status);
            box.append(line);
            if (data.status === "done") {
                if (data.score !== undefined && data.score !== null) {
                    box.append($("<p>").text("{{ lang._('Score') }}: " + data.score + "/100 (" + data.grade + ")"
                        + ((data.alerts || []).length ? " — {{ lang._('urgent finding open') }}" : "")));
                }
                box.append($("<a class='btn btn-primary'>").attr("href", "/api/kashef/service/report")
                    .text("{{ lang._('Download the report') }}"));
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
                $("#kashef_status").empty().append($("<p>").text("{{ lang._('Deleted from the Kashef server and from this firewall.') }}"));
            });
        });
        poll();
    });
</script>

<div class="content-box" style="padding-bottom: 1.5em;">
    {{ partial("layout_partials/base_form", ['fields': settings, 'id': 'frm_settings']) }}
    <div class="col-md-12">
        <button class="btn btn-primary" id="saveAct" type="button"><b>{{ lang._('Save') }}</b> <i id="saveAct_progress"></i></button>
    </div>
</div>

<div class="content-box" style="padding: 1em;">
    <p>{{ lang._('Kashef prepares a copy of this configuration with every secret removed (password hashes, pre-shared and private keys, API keys, OTP seeds, RADIUS, LDAP, SNMP and dynamic DNS secrets). Nothing is sent until you have read the copy below and confirmed.') }}</p>
    <button class="btn btn-default" id="prepareAct" type="button">{{ lang._('Prepare the copy') }} <i id="prepare_progress"></i></button>
    <button class="btn btn-default" id="deleteAct" type="button">{{ lang._('Delete the report') }}</button>

    <div id="kashef_review" style="display:none; margin-top:1em;">
        <p>{{ lang._('SHA-256 of the copy') }}: <code id="kashef_sha"></code> — <span id="kashef_size"></span> {{ lang._('bytes') }}</p>
        <p>{{ lang._('Removed or replaced') }}:</p>
        <ul id="kashef_removed"></ul>
        <textarea id="kashef_preview" readonly rows="18" style="width:100%; font-family:monospace; font-size:12px;"></textarea>
        <div class="checkbox"><label><input type="checkbox" id="kashef_reviewed"> {{ lang._('I have reviewed this copy; send exactly this to the Kashef server.') }}</label></div>
        <button class="btn btn-primary" id="sendAct" type="button" disabled>{{ lang._('Send to Kashef') }} <i id="send_progress"></i></button>
    </div>
    <div id="kashef_status" style="margin-top:1em;"></div>
</div>
