(function (root) {
    "use strict";
    if (root._ && typeof root._.noConflict === "function") {
        root.lodash = root._.noConflict();
    }
}(window));
