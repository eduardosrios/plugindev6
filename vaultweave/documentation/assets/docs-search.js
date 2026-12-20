(function (root) {
    "use strict";

    function words(value) {
        var parts = value.toLowerCase().replace(/^\s+|\s+$/g, "").split(/\s+/);
        var result = [];
        var i;
        for (i = 0; i < parts.length; i += 1) {
            if (parts[i] && result.indexOf(parts[i]) === -1) {
                result.push(parts[i]);
            }
        }
        return result;
    }

    function excerpt(body, terms, phrase) {
        var lower = body.toLowerCase();
        var position = lower.indexOf(phrase);
        var found;
        var start;
        var end;
        var boundary;
        var i;
        if (position === -1) {
            for (i = 0; i < terms.length; i += 1) {
                found = lower.indexOf(terms[i]);
                if (found !== -1 && (position === -1 || found < position)) {
                    position = found;
                }
            }
        }
        start = position > 65 ? position - 65 : 0;
        if (start > 0) {
            boundary = body.indexOf(" ", start);
            if (boundary !== -1 && boundary < position) {
                start = boundary + 1;
            }
        }
        end = Math.min(body.length, start + 220);
        if (end < body.length) {
            boundary = body.lastIndexOf(" ", end);
            if (boundary > start + 120) {
                end = boundary;
            }
        }
        return (start > 0 ? "…" : "") + body.slice(start, end) +
            (end < body.length ? "…" : "");
    }

    function search(data, query, limit) {
        var terms;
        var phrase;
        var rows;
        var matches = [];
        var item;
        var title;
        var body;
        var haystack;
        var score;
        var phraseRank;
        var qualifies;
        var maximum;
        var result = [];
        var i;
        var j;
        if (!data || !Array.isArray(data.sections) || typeof query !== "string") {
            return result;
        }
        terms = words(query);
        phrase = query.toLowerCase().replace(/\s+/g, " ").replace(/^ | $/g, "");
        if (!terms.length) {
            return result;
        }
        maximum = typeof limit === "number" && isFinite(limit) && limit >= 1 ?
            Math.min(20, Math.floor(limit)) : 8;
        rows = data.sections;
        for (i = 0; i < rows.length; i += 1) {
            item = rows[i];
            if (!item || typeof item.id !== "string" || typeof item.title !== "string" ||
                    typeof item.body !== "string" || typeof item.chapter !== "string") {
                continue;
            }
            title = item.title.toLowerCase();
            body = item.body.toLowerCase();
            haystack = title + " " + body;
            phraseRank = title.indexOf(phrase) !== -1 ? 2 :
                (body.indexOf(phrase) !== -1 ? 1 : 0);
            score = 0;
            qualifies = true;
            for (j = 0; j < terms.length; j += 1) {
                if (haystack.indexOf(terms[j]) === -1) {
                    qualifies = false;
                    break;
                }
                score += title.indexOf(terms[j]) !== -1 ? 20 : 1;
            }
            if (qualifies) {
                matches.push({item: item, phraseRank: phraseRank, score: score, order: i});
            }
        }
        matches.sort(function (left, right) {
            return right.phraseRank - left.phraseRank ||
                right.score - left.score || left.order - right.order;
        });
        for (i = 0; i < matches.length && i < maximum; i += 1) {
            item = matches[i].item;
            result.push({
                id: item.id,
                href: "#" + item.id,
                title: item.title,
                chapter: item.chapter,
                excerpt: excerpt(item.body, terms, phrase)
            });
        }
        return result;
    }

    root.VWVDocsSearch = {search: search};
}(window));
