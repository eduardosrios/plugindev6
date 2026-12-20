(function () {
    "use strict";
    var input = document.getElementById("guide-search");
    var results = document.getElementById("search-results");
    var list = document.getElementById("search-list");
    var status = document.getElementById("search-status");
    var clear = document.getElementById("search-clear");
    var toggle = document.getElementById("chapters-toggle");
    var sidebar = document.getElementById("chapter-sidebar");
    var region = document.getElementById("chapter-scroll");
    var chapterLinks = document.querySelectorAll(".chapter-link");
    var chapterHeadings = document.querySelectorAll(".guide-chapter > h2");
    var current = document.getElementById("current-chapter");
    var scheduled = false;
    var scroller;

    function setChapter(id) {
        var i;
        for (i = 0; i < chapterLinks.length; i += 1) {
            if (chapterLinks[i].getAttribute("href") === "#" + id) {
                chapterLinks[i].setAttribute("aria-current", "location");
                current.textContent = chapterLinks[i].getAttribute("data-title");
            } else {
                chapterLinks[i].removeAttribute("aria-current");
            }
        }
    }

    function activateAnchor(hash) {
        var heading;
        var chapter;
        if (!hash || hash.charAt(0) !== "#") {
            return;
        }
        heading = document.getElementById(hash.slice(1));
        if (!heading) {
            return;
        }
        heading.setAttribute("tabindex", "-1");
        heading.focus({preventScroll: true});
        heading.scrollIntoView({block: "start"});
        chapter = heading.closest(".guide-chapter");
        if (chapter) {
            setChapter(chapter.getAttribute("aria-labelledby"));
        }
        sidebar.removeAttribute("data-open");
        toggle.setAttribute("aria-expanded", "false");
    }

    function emptyResults() {
        while (list.firstChild) {
            list.removeChild(list.firstChild);
        }
    }

    function search() {
        var query = input.value.replace(/^\s+|\s+$/g, "");
        var matches;
        var item;
        var link;
        var chapter;
        var excerpt;
        var i;
        emptyResults();
        clear.hidden = query.length === 0;
        if (!query) {
            results.hidden = true;
            status.textContent = "";
            return;
        }
        matches = window.VWVDocsSearch.search(window.VWVDocsSearchData, query, 8);
        results.hidden = false;
        status.textContent = matches.length ? matches.length + " matching sections. Choose a result to read." : "No matching sections. Try fewer or different words.";
        for (i = 0; i < matches.length; i += 1) {
            item = document.createElement("li");
            link = document.createElement("a");
            link.href = matches[i].href;
            link.className = "search-result";
            chapter = document.createElement("span");
            chapter.className = "result-chapter";
            chapter.textContent = matches[i].chapter;
            link.appendChild(chapter);
            chapter = document.createElement("strong");
            chapter.className = "result-title";
            chapter.textContent = matches[i].title;
            link.appendChild(chapter);
            excerpt = document.createElement("span");
            excerpt.className = "result-excerpt";
            excerpt.textContent = matches[i].excerpt;
            link.appendChild(excerpt);
            item.appendChild(link);
            list.appendChild(item);
        }
        results.scrollIntoView({block: "start"});
    }

    function clearSearch() {
        input.value = "";
        search();
        input.focus();
    }

    function observeScroll() {
        var active = chapterHeadings[0];
        var i;
        for (i = 0; i < chapterHeadings.length; i += 1) {
            if (chapterHeadings[i].getBoundingClientRect().top <= 220) {
                active = chapterHeadings[i];
            }
        }
        if (active) {
            setChapter(active.id);
        }
        scheduled = false;
    }

    input.addEventListener("input", search);
    document.getElementById("search-form").addEventListener("submit", function (event) {
        event.preventDefault();
        search();
        if (list.querySelector("a")) {
            list.querySelector("a").focus();
        }
    });
    clear.addEventListener("click", clearSearch);
    toggle.addEventListener("click", function () {
        var open = toggle.getAttribute("aria-expanded") !== "true";
        toggle.setAttribute("aria-expanded", open ? "true" : "false");
        if (open) {
            sidebar.setAttribute("data-open", "true");
        } else {
            sidebar.removeAttribute("data-open");
        }
    });
    document.addEventListener("keydown", function (event) {
        var tag = event.target.tagName;
        if (event.key === "/" && !event.ctrlKey && !event.metaKey && !event.altKey && tag !== "INPUT" && tag !== "TEXTAREA" && !event.target.isContentEditable) {
            event.preventDefault();
            input.focus();
        }
        if (event.key === "Escape" && !results.hidden) {
            clearSearch();
        }
    });
    document.addEventListener("click", function (event) {
        var link = event.target.closest("a[href]");
        var href = link ? link.getAttribute("href") : "";
        if (href && href.charAt(0) === "#" && document.getElementById(href.slice(1))) {
            results.hidden = true;
            window.setTimeout(function () { activateAnchor(href); }, 0);
        }
    });
    window.addEventListener("hashchange", function () { activateAnchor(window.location.hash); });
    window.addEventListener("scroll", function () {
        if (!scheduled) {
            scheduled = true;
            window.requestAnimationFrame(observeScroll);
        }
    }, {passive: true});
    if (typeof window.VWVSimpleBar === "function" && window.ResizeObserver && window.MutationObserver && window.CSS && window.CSS.supports("scrollbar-width", "none")) {
        try {
            scroller = new window.VWVSimpleBar(region, {autoHide: false, ariaLabel: "Guide chapters"});
            scroller.getScrollElement().setAttribute("tabindex", "0");
            region.setAttribute("data-vwv-scroll", "simplebar");
        } catch (error) {
            region.setAttribute("data-vwv-scroll", "native");
        }
    } else {
        region.setAttribute("data-vwv-scroll", "native");
    }
    observeScroll();
    if (window.location.hash) {
        activateAnchor(window.location.hash);
    }
}());
