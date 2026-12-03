/*
    Fills the status page's "Web Application Firewall" panel from
    /api/waf/summary: this node's events of the last 24 hours. Counts and
    list entries open the Web Application Firewall page filtered to them.
*/
(function(){
    function rankList(target, entries, filterKey, label){
        let box = $(target).empty();
        if (!entries || entries.length == 0){
            box.append($(`<p style="color: var(--text_color_secondary);"></p>`).text("None"));
            return;
        }
        let max = entries[0].count;
        entries.forEach(function(e){
            let row = $(`<div class="rankingBarRow"></div>`);
            let lbl = $(`<div class="rankingLabel"></div>`);
            lbl.append($(`<span></span>`).text(label(e)).attr("title", e.label || e.key));
            lbl.append($(`<span class="rankingCount"></span>`).text(abbreviateNumber(e.count)));
            row.append(lbl);
            row.append($(`<div class="rankingBarTrack"><div class="rankingBarFill"></div></div>`));
            row.find(".rankingBarFill").css("width", (max > 0 ? e.count / max * 100 : 0) + "%");
            row.on("click", function(){
                let f = {hours: "24"};
                f[filterKey] = e.key;
                wafShowEvents(f);
            });
            box.append(row);
        });
    }

    function hourly(hours){
        let box = $("#wafPanelHourly").empty();
        let max = Math.max(1, ...hours.map(h => h.blocked + h.detected));
        hours.forEach(function(h){
            let col = $(`<div class="wafHour"><div class="wafHourBlocked"></div><div class="wafHourDetected"></div></div>`);
            col.find(".wafHourBlocked").css("height", (h.blocked / max * 100) + "%");
            col.find(".wafHourDetected").css("height", (h.detected / max * 100) + "%");
            col.attr("title", new Date(h.start).toLocaleTimeString([], {hour: "2-digit", minute: "2-digit"}) + ": " + h.blocked + " blocked, " + h.detected + " detected");
            box.append(col);
        });
    }

    function update(){
        if (!$("#status").is(":visible") || $("#wafPanelHourly").length == 0){
            return;
        }
        $.ajax({
            url: "/api/waf/summary",
            timeout: 5000,
            success: function(data){
                if (!data || data.error != undefined){
                    $("#wafPanelSub").text("Not running");
                    return;
                }
                let s = data.summary;
                $("#wafPanelSub").text(data.enabled ? "Attacks in the last 24 hours on this node" : "Off (Access > Firewall (WAF)). Attacks in the last 24 hours on this node");
                $("#wafPanelBlocked").text(abbreviateNumber(s.blocked));
                $("#wafPanelDetected").text(abbreviateNumber(s.detected));
                hourly(s.hourly || []);
                rankList("#wafPanelRules", s.topRules, "ruleId", e => e.key + " " + (e.label || ""));
                rankList("#wafPanelHosts", s.topHosts, "host", e => e.key);
                rankList("#wafPanelClients", s.topClients, "client", e => e.key);
            }
        });
    }

    $("#status").on("click", ".wafPanelLink", function(){
        try { wafShowEvents(JSON.parse($(this).attr("data-filter"))); } catch (e) {}
    });

    update();
    setInterval(update, 60000);
    let previous = tabSwitchEventBind["status"];
    tabSwitchEventBind["status"] = function(){
        if (typeof previous == "function") previous();
        update();
    };
})();
