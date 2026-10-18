/* global WeakMap: false */
(function () {
    "use strict";
var __extends = (function () {
    var extendStatics = function (d, b) {
        extendStatics = Object.setPrototypeOf;
        return extendStatics(d, b);
    };
    return function (d, b) {
        if (typeof b !== "function" && b !== null)
            throw new TypeError("Class extends value " + String(b) + " is not a constructor or null");
        extendStatics(d, b);
        function VWVStaticBase() { this.constructor = d; }
        d.prototype = b === null ? Object.create(b) : (VWVStaticBase.prototype = b.prototype, new VWVStaticBase());
    };
})();
/*! SimpleBar 6.3.3 / simplebar-core 1.3.2 maintained VaultWeave preview build.
 * Upstream: https://github.com/Grsmto/simplebar, MIT, Jonathan Nicol / Adrien Denat.
 * Uses the explicitly enqueued WordPress core lodash debounce/throttle API.
 * ES5 syntax; ES2015 supported-browser runtime. Unminified. Native scrolling is retained.
 * Full notices and exact maintained changes accompany this build.
 */
(function () {
    if (!window.lodash || typeof window.lodash.debounce !== 'function' || typeof window.lodash.throttle !== 'function') {
        return;
    }
    (function () {
        var __defProp = Object.defineProperty;
        var __getOwnPropSymbols = Object.getOwnPropertySymbols;
        var __hasOwnProp = Object.prototype.hasOwnProperty;
        var __propIsEnum = Object.prototype.propertyIsEnumerable;
        var __defNormalProp = function (obj, key, value) { return key in obj ? __defProp(obj, key, { enumerable: true, configurable: true, writable: true, value: value }) : obj[key] = value; };
        var __spreadValues = function (a, b) {
            for (var prop in b || (b = {}))
                if (__hasOwnProp.call(b, prop))
                    __defNormalProp(a, prop, b[prop]);
            if (__getOwnPropSymbols)
                for (var _l = 0, _m = __getOwnPropSymbols(b); _l < _m.length; _l++) {
                    var symbol = _m[_l];
                    if (__propIsEnum.call(b, symbol))
                        __defNormalProp(a, symbol, b[symbol]);
                }
            return a;
        };
        var __export = function (target, all) {
            for (var name in all)
                __defProp(target, name, { get: all[name], enumerable: true });
        };
        var __publicField = function (obj, key, value) { return __defNormalProp(obj, key, value); };
        // wordpress-core:lodash-es/debounce.js
        var method = window.lodash.debounce;
        var debounce_default = method;
        // wordpress-core:lodash-es/throttle.js
        var method2 = window.lodash.throttle;
        var throttle_default = method2;
        // helpers.ts
        var helpers_exports = {};
        __export(helpers_exports, {
            addClasses: function () { return addClasses; },
            canUseDOM: function () { return canUseDOM; },
            classNamesToQuery: function () { return classNamesToQuery; },
            getElementDocument: function () { return getElementDocument; },
            getElementWindow: function () { return getElementWindow; },
            getOptions: function () { return getOptions; },
            removeClasses: function () { return removeClasses; }
        });
        function getElementWindow(element) {
            if (!element || !element.ownerDocument || !element.ownerDocument.defaultView) {
                return window;
            }
            return element.ownerDocument.defaultView;
        }
        function getElementDocument(element) {
            if (!element || !element.ownerDocument) {
                return document;
            }
            return element.ownerDocument;
        }
        var getOptions = function (obj) {
            var initialObj = {};
            var options = Array.prototype.reduce.call(obj, function (acc, attribute) {
                var option = attribute.name.match(/data-simplebar-(.+)/);
                if (option) {
                    var key = option[1].replace(/\W+(.)/g, function (_, chr) { return chr.toUpperCase(); });
                    switch (attribute.value) {
                        case "true":
                            acc[key] = true;
                            break;
                        case "false":
                            acc[key] = false;
                            break;
                        case void 0:
                            acc[key] = true;
                            break;
                        default:
                            acc[key] = attribute.value;
                    }
                }
                return acc;
            }, initialObj);
            return options;
        };
        function addClasses(el, classes) {
            var _l;
            if (!el)
                return;
            (_l = el.classList).add.apply(_l, classes.split(" "));
        }
        function removeClasses(el, classes) {
            if (!el)
                return;
            classes.split(" ").forEach(function (className) {
                el.classList.remove(className);
            });
        }
        function classNamesToQuery(classNames) {
            return ".".concat(classNames.split(" ").join("."));
        }
        var canUseDOM = !!(typeof window !== "undefined" && window.document && window.document.createElement);
        // scrollbar-width.ts
        var cachedScrollbarWidth = null;
        var cachedDevicePixelRatio = null;
        if (canUseDOM) {
            window.addEventListener("resize", function () {
                if (cachedDevicePixelRatio !== window.devicePixelRatio) {
                    cachedDevicePixelRatio = window.devicePixelRatio;
                    cachedScrollbarWidth = null;
                }
            });
        }
        function scrollbarWidth() {
            if (cachedScrollbarWidth === null) {
                if (typeof document === "undefined") {
                    cachedScrollbarWidth = 0;
                    return cachedScrollbarWidth;
                }
                var body = document.body;
                var box = document.createElement("div");
                box.classList.add("vwv-simplebar-hide-scrollbar");
                body.appendChild(box);
                var width = box.getBoundingClientRect().right;
                body.removeChild(box);
                cachedScrollbarWidth = width;
            }
            return cachedScrollbarWidth;
        }
        // index.ts
        var getElementWindow2 = helpers_exports.getElementWindow, getElementDocument2 = helpers_exports.getElementDocument, getOptions2 = helpers_exports.getOptions, addClasses2 = helpers_exports.addClasses, removeClasses2 = helpers_exports.removeClasses, classNamesToQuery2 = helpers_exports.classNamesToQuery;
        var VWVSimpleBarCore = /** @class */ (function () {
            function VWVSimpleBarCore(element, options) {
                if (options === void 0) { options = {}; }
                var _this = this;
                __publicField(this, "vwvLayoutPass", 0);
                __publicField(this, "el");
                __publicField(this, "options");
                __publicField(this, "classNames");
                __publicField(this, "axis");
                __publicField(this, "draggedAxis");
                __publicField(this, "removePreventClickId", null);
                __publicField(this, "minScrollbarWidth", 20);
                __publicField(this, "stopScrollDelay", 175);
                __publicField(this, "isScrolling", false);
                __publicField(this, "isMouseEntering", false);
                __publicField(this, "isDragging", false);
                __publicField(this, "scrollXTicking", false);
                __publicField(this, "scrollYTicking", false);
                __publicField(this, "wrapperEl", null);
                __publicField(this, "contentWrapperEl", null);
                __publicField(this, "contentEl", null);
                __publicField(this, "offsetEl", null);
                __publicField(this, "maskEl", null);
                __publicField(this, "placeholderEl", null);
                __publicField(this, "heightAutoObserverWrapperEl", null);
                __publicField(this, "heightAutoObserverEl", null);
                __publicField(this, "rtlHelpers", null);
                __publicField(this, "scrollbarWidth", 0);
                __publicField(this, "resizeObserver", null);
                __publicField(this, "mutationObserver", null);
                __publicField(this, "elStyles", null);
                __publicField(this, "isRtl", null);
                __publicField(this, "mouseX", 0);
                __publicField(this, "mouseY", 0);
                __publicField(this, "onMouseMove", function () {
                });
                __publicField(this, "onWindowResize", function () {
                });
                __publicField(this, "onStopScrolling", function () {
                });
                __publicField(this, "onMouseEntered", function () {
                });
                /**
                 * On scroll event handling
                 */
                __publicField(this, "onScroll", function () {
                    var elWindow = getElementWindow2(_this.el);
                    if (!_this.scrollXTicking) {
                        elWindow.requestAnimationFrame(_this.scrollX);
                        _this.scrollXTicking = true;
                    }
                    if (!_this.scrollYTicking) {
                        elWindow.requestAnimationFrame(_this.scrollY);
                        _this.scrollYTicking = true;
                    }
                    if (!_this.isScrolling) {
                        _this.isScrolling = true;
                        addClasses2(_this.el, _this.classNames.scrolling);
                    }
                    _this.showScrollbar("x");
                    _this.showScrollbar("y");
                    _this.onStopScrolling();
                });
                __publicField(this, "scrollX", function () {
                    if (_this.axis.x.isOverflowing) {
                        _this.positionScrollbar("x");
                    }
                    _this.scrollXTicking = false;
                });
                __publicField(this, "scrollY", function () {
                    if (_this.axis.y.isOverflowing) {
                        _this.positionScrollbar("y");
                    }
                    _this.scrollYTicking = false;
                });
                __publicField(this, "_onStopScrolling", function () {
                    removeClasses2(_this.el, _this.classNames.scrolling);
                    if (_this.options.autoHide) {
                        _this.hideScrollbar("x");
                        _this.hideScrollbar("y");
                    }
                    _this.isScrolling = false;
                });
                __publicField(this, "onMouseEnter", function () {
                    if (!_this.isMouseEntering) {
                        addClasses2(_this.el, _this.classNames.mouseEntered);
                        _this.showScrollbar("x");
                        _this.showScrollbar("y");
                        _this.isMouseEntering = true;
                    }
                    _this.onMouseEntered();
                });
                __publicField(this, "_onMouseEntered", function () {
                    removeClasses2(_this.el, _this.classNames.mouseEntered);
                    if (_this.options.autoHide) {
                        _this.hideScrollbar("x");
                        _this.hideScrollbar("y");
                    }
                    _this.isMouseEntering = false;
                });
                __publicField(this, "_onMouseMove", function (e) {
                    _this.mouseX = e.clientX;
                    _this.mouseY = e.clientY;
                    if (_this.axis.x.isOverflowing || _this.axis.x.forceVisible) {
                        _this.onMouseMoveForAxis("x");
                    }
                    if (_this.axis.y.isOverflowing || _this.axis.y.forceVisible) {
                        _this.onMouseMoveForAxis("y");
                    }
                });
                __publicField(this, "onMouseLeave", function () {
                    _this.onMouseMove.cancel();
                    if (_this.axis.x.isOverflowing || _this.axis.x.forceVisible) {
                        _this.onMouseLeaveForAxis("x");
                    }
                    if (_this.axis.y.isOverflowing || _this.axis.y.forceVisible) {
                        _this.onMouseLeaveForAxis("y");
                    }
                    _this.mouseX = -1;
                    _this.mouseY = -1;
                });
                __publicField(this, "_onWindowResize", function () {
                    _this.scrollbarWidth = _this.getScrollbarWidth();
                    _this.hideNativeScrollbar();
                });
                __publicField(this, "onPointerEvent", function (e) {
                    if (!_this.axis.x.track.el || !_this.axis.y.track.el || !_this.axis.x.scrollbar.el || !_this.axis.y.scrollbar.el)
                        return;
                    var isWithinTrackXBounds, isWithinTrackYBounds;
                    _this.axis.x.track.rect = _this.axis.x.track.el.getBoundingClientRect();
                    _this.axis.y.track.rect = _this.axis.y.track.el.getBoundingClientRect();
                    if (_this.axis.x.isOverflowing || _this.axis.x.forceVisible) {
                        isWithinTrackXBounds = _this.isWithinBounds(_this.axis.x.track.rect);
                    }
                    if (_this.axis.y.isOverflowing || _this.axis.y.forceVisible) {
                        isWithinTrackYBounds = _this.isWithinBounds(_this.axis.y.track.rect);
                    }
                    if (isWithinTrackXBounds || isWithinTrackYBounds) {
                        e.stopPropagation();
                        if (e.type === "pointerdown" && e.pointerType !== "touch") {
                            if (isWithinTrackXBounds) {
                                _this.axis.x.scrollbar.rect = _this.axis.x.scrollbar.el.getBoundingClientRect();
                                if (_this.isWithinBounds(_this.axis.x.scrollbar.rect)) {
                                    _this.onDragStart(e, "x");
                                }
                                else {
                                    _this.onTrackClick(e, "x");
                                }
                            }
                            if (isWithinTrackYBounds) {
                                _this.axis.y.scrollbar.rect = _this.axis.y.scrollbar.el.getBoundingClientRect();
                                if (_this.isWithinBounds(_this.axis.y.scrollbar.rect)) {
                                    _this.onDragStart(e, "y");
                                }
                                else {
                                    _this.onTrackClick(e, "y");
                                }
                            }
                        }
                    }
                });
                /**
                 * Drag scrollbar handle
                 */
                __publicField(this, "drag", function (e) {
                    var _a, _b, _c, _d, _e, _f, _g, _h, _i, _j, _k;
                    if (!_this.draggedAxis || !_this.contentWrapperEl)
                        return;
                    var eventOffset;
                    var track = _this.axis[_this.draggedAxis].track;
                    var trackSize = (_b = (_a = track.rect) == null ? void 0 : _a[_this.axis[_this.draggedAxis].sizeAttr]) != null ? _b : 0;
                    var scrollbar = _this.axis[_this.draggedAxis].scrollbar;
                    var contentSize = (_d = (_c = _this.contentWrapperEl) == null ? void 0 : _c[_this.axis[_this.draggedAxis].scrollSizeAttr]) != null ? _d : 0;
                    var hostSize = parseInt((_f = (_e = _this.elStyles) == null ? void 0 : _e[_this.axis[_this.draggedAxis].sizeAttr]) != null ? _f : "0px", 10);
                    e.preventDefault();
                    e.stopPropagation();
                    if (_this.draggedAxis === "y") {
                        eventOffset = e.pageY;
                    }
                    else {
                        eventOffset = e.pageX;
                    }
                    var dragPos = eventOffset - ((_h = (_g = track.rect) == null ? void 0 : _g[_this.axis[_this.draggedAxis].offsetAttr]) != null ? _h : 0) - _this.axis[_this.draggedAxis].dragOffset;
                    dragPos = _this.draggedAxis === "x" && _this.isRtl ? ((_j = (_i = track.rect) == null ? void 0 : _i[_this.axis[_this.draggedAxis].sizeAttr]) != null ? _j : 0) - scrollbar.size - dragPos : dragPos;
                    var dragPerc = dragPos / (trackSize - scrollbar.size);
                    var scrollPos = dragPerc * (contentSize - hostSize);
                    if (_this.draggedAxis === "x" && _this.isRtl) {
                        scrollPos = ((_k = VWVSimpleBarCore.getRtlHelpers()) == null ? void 0 : _k.isScrollingToNegative) ? -scrollPos : scrollPos;
                    }
                    _this.contentWrapperEl[_this.axis[_this.draggedAxis].scrollOffsetAttr] = scrollPos;
                });
                /**
                 * End scroll handle drag
                 */
                __publicField(this, "onEndDrag", function (e) {
                    _this.isDragging = false;
                    var elDocument = getElementDocument2(_this.el);
                    var elWindow = getElementWindow2(_this.el);
                    e.preventDefault();
                    e.stopPropagation();
                    removeClasses2(_this.el, _this.classNames.dragging);
                    _this.onStopScrolling();
                    elDocument.removeEventListener("mousemove", _this.drag, true);
                    elDocument.removeEventListener("mouseup", _this.onEndDrag, true);
                    _this.removePreventClickId = elWindow.setTimeout(function () {
                        elDocument.removeEventListener("click", _this.preventClick, true);
                        elDocument.removeEventListener("dblclick", _this.preventClick, true);
                        _this.removePreventClickId = null;
                    });
                });
                /**
                 * Handler to ignore click events during drag
                 */
                __publicField(this, "preventClick", function (e) {
                    e.preventDefault();
                    e.stopPropagation();
                });
                this.el = element;
                this.options = __spreadValues(__spreadValues({}, VWVSimpleBarCore.defaultOptions), options);
                this.classNames = __spreadValues(__spreadValues({}, VWVSimpleBarCore.defaultOptions.classNames), options.classNames);
                this.axis = {
                    x: {
                        scrollOffsetAttr: "scrollLeft",
                        sizeAttr: "width",
                        scrollSizeAttr: "scrollWidth",
                        offsetSizeAttr: "offsetWidth",
                        offsetAttr: "left",
                        overflowAttr: "overflowX",
                        dragOffset: 0,
                        isOverflowing: true,
                        forceVisible: false,
                        track: { size: null, el: null, rect: null, isVisible: false },
                        scrollbar: { size: null, el: null, rect: null, isVisible: false }
                    },
                    y: {
                        scrollOffsetAttr: "scrollTop",
                        sizeAttr: "height",
                        scrollSizeAttr: "scrollHeight",
                        offsetSizeAttr: "offsetHeight",
                        offsetAttr: "top",
                        overflowAttr: "overflowY",
                        dragOffset: 0,
                        isOverflowing: true,
                        forceVisible: false,
                        track: { size: null, el: null, rect: null, isVisible: false },
                        scrollbar: { size: null, el: null, rect: null, isVisible: false }
                    }
                };
                if (typeof this.el !== "object" || !this.el.nodeName) {
                    throw new Error("Argument passed to SimpleBar must be an HTML element instead of ".concat(this.el));
                }
                this.onMouseMove = throttle_default(this._onMouseMove, 64);
                this.onWindowResize = debounce_default(this._onWindowResize, 64, { leading: true });
                this.onStopScrolling = debounce_default(this._onStopScrolling, this.stopScrollDelay);
                this.onMouseEntered = debounce_default(this._onMouseEntered, this.stopScrollDelay);
                this.init();
            }
            /**
             * Helper to fix browsers inconsistency on RTL:
             *  - Firefox inverts the scrollbar initial position
             *  - IE11 inverts both scrollbar position and scrolling offset
             * Directly inspired by @KingSora's OverlayScrollbars https://github.com/KingSora/OverlayScrollbars/blob/master/js/OverlayScrollbars.js#L1634
             */
            VWVSimpleBarCore.getRtlHelpers = function () {
                if (VWVSimpleBarCore.rtlHelpers) {
                    return VWVSimpleBarCore.rtlHelpers;
                }
                var dummyDiv = document.createElement("div");
                dummyDiv.innerHTML = '<div class="vwv-simplebar-dummy-scrollbar-size"><div></div></div>';
                var scrollbarDummyEl = dummyDiv.firstElementChild;
                var dummyChild = scrollbarDummyEl == null ? void 0 : scrollbarDummyEl.firstElementChild;
                if (!dummyChild)
                    return null;
                document.body.appendChild(scrollbarDummyEl);
                scrollbarDummyEl.scrollLeft = 0;
                var dummyContainerOffset = VWVSimpleBarCore.getOffset(scrollbarDummyEl);
                var dummyChildOffset = VWVSimpleBarCore.getOffset(dummyChild);
                scrollbarDummyEl.scrollLeft = -999;
                var dummyChildOffsetAfterScroll = VWVSimpleBarCore.getOffset(dummyChild);
                document.body.removeChild(scrollbarDummyEl);
                VWVSimpleBarCore.rtlHelpers = {
                    // determines if the scrolling is responding with negative values
                    isScrollOriginAtZero: dummyContainerOffset.left !== dummyChildOffset.left,
                    // determines if the origin scrollbar position is inverted or not (positioned on left or right)
                    isScrollingToNegative: dummyChildOffset.left !== dummyChildOffsetAfterScroll.left
                };
                return VWVSimpleBarCore.rtlHelpers;
            };
            VWVSimpleBarCore.prototype.getScrollbarWidth = function () {
                try {
                    if (this.contentWrapperEl && getComputedStyle(this.contentWrapperEl, "::-webkit-scrollbar").display === "none" || "scrollbarWidth" in document.documentElement.style || "-ms-overflow-style" in document.documentElement.style) {
                        return 0;
                    }
                    else {
                        return scrollbarWidth();
                    }
                }
                catch (e) {
                    return scrollbarWidth();
                }
            };
            VWVSimpleBarCore.getOffset = function (el) {
                var rect = el.getBoundingClientRect();
                var elDocument = getElementDocument2(el);
                var elWindow = getElementWindow2(el);
                return {
                    top: rect.top + (elWindow.pageYOffset || elDocument.documentElement.scrollTop),
                    left: rect.left + (elWindow.pageXOffset || elDocument.documentElement.scrollLeft)
                };
            };
            VWVSimpleBarCore.prototype.init = function () {
                if (canUseDOM) {
                    this.initDOM();
                    this.rtlHelpers = VWVSimpleBarCore.getRtlHelpers();
                    this.scrollbarWidth = this.getScrollbarWidth();
                    this.recalculate();
                    this.initListeners();
                }
            };
            VWVSimpleBarCore.prototype.initDOM = function () {
                var _a, _b;
                this.wrapperEl = this.el.querySelector(classNamesToQuery2(this.classNames.wrapper));
                this.contentWrapperEl = this.options.scrollableNode || this.el.querySelector(classNamesToQuery2(this.classNames.contentWrapper));
                this.contentEl = this.options.contentNode || this.el.querySelector(classNamesToQuery2(this.classNames.contentEl));
                this.offsetEl = this.el.querySelector(classNamesToQuery2(this.classNames.offset));
                this.maskEl = this.el.querySelector(classNamesToQuery2(this.classNames.mask));
                this.placeholderEl = this.findChild(this.wrapperEl, classNamesToQuery2(this.classNames.placeholder));
                this.heightAutoObserverWrapperEl = this.el.querySelector(classNamesToQuery2(this.classNames.heightAutoObserverWrapperEl));
                this.heightAutoObserverEl = this.el.querySelector(classNamesToQuery2(this.classNames.heightAutoObserverEl));
                this.axis.x.track.el = this.findChild(this.el, "".concat(classNamesToQuery2(this.classNames.track)).concat(classNamesToQuery2(this.classNames.horizontal)));
                this.axis.y.track.el = this.findChild(this.el, "".concat(classNamesToQuery2(this.classNames.track)).concat(classNamesToQuery2(this.classNames.vertical)));
                this.axis.x.scrollbar.el = ((_a = this.axis.x.track.el) == null ? void 0 : _a.querySelector(classNamesToQuery2(this.classNames.scrollbar))) || null;
                this.axis.y.scrollbar.el = ((_b = this.axis.y.track.el) == null ? void 0 : _b.querySelector(classNamesToQuery2(this.classNames.scrollbar))) || null;
                if (!this.options.autoHide) {
                    addClasses2(this.axis.x.scrollbar.el, this.classNames.visible);
                    addClasses2(this.axis.y.scrollbar.el, this.classNames.visible);
                }
            };
            VWVSimpleBarCore.prototype.initListeners = function () {
                var _this = this;
                var elWindow = getElementWindow2(this.el);
                this.el.addEventListener("mouseenter", this.onMouseEnter);
                this.el.addEventListener("pointerdown", this.onPointerEvent, true);
                this.el.addEventListener("mousemove", this.onMouseMove);
                this.el.addEventListener("mouseleave", this.onMouseLeave);
                if (this.contentWrapperEl) {
                    this.contentWrapperEl.addEventListener("scroll", this.onScroll);
                }
                elWindow.addEventListener("resize", this.onWindowResize);
                if (!this.contentEl)
                    return;
                if (window.ResizeObserver) {
                    var resizeObserverStarted_1 = false;
                    var resizeObserver = elWindow.ResizeObserver || window.ResizeObserver;
                    this.resizeObserver = new resizeObserver(function () {
                        if (!resizeObserverStarted_1)
                            return;
                        elWindow.requestAnimationFrame(function () {
                            _this.recalculate();
                        });
                    });
                    this.resizeObserver.observe(this.el);
                    this.resizeObserver.observe(this.contentEl);
                    elWindow.requestAnimationFrame(function () {
                        resizeObserverStarted_1 = true;
                    });
                }
                this.mutationObserver = new elWindow.MutationObserver(function () {
                    elWindow.requestAnimationFrame(function () {
                        _this.recalculate();
                    });
                });
                this.mutationObserver.observe(this.contentEl, {
                    childList: true,
                    subtree: true,
                    characterData: true
                });
            };
            VWVSimpleBarCore.prototype.recalculate = function () {
                var _a, _b;
                var vwvBeforeWidth = (_a = this.contentWrapperEl) == null ? void 0 : _a.offsetWidth;
                var vwvBeforeHeight = (_b = this.contentWrapperEl) == null ? void 0 : _b.offsetHeight;
                if (!this.heightAutoObserverEl || !this.contentEl || !this.contentWrapperEl || !this.wrapperEl || !this.placeholderEl)
                    return;
                var elWindow = getElementWindow2(this.el);
                this.elStyles = elWindow.getComputedStyle(this.el);
                this.isRtl = this.elStyles.direction === "rtl";
                var contentElOffsetWidth = this.contentEl.offsetWidth;
                var isHeightAuto = this.heightAutoObserverEl.offsetHeight <= 1;
                var isWidthAuto = this.heightAutoObserverEl.offsetWidth <= 1 || contentElOffsetWidth > 0;
                var contentWrapperElOffsetWidth = this.contentWrapperEl.offsetWidth;
                var elOverflowX = this.elStyles.overflowX;
                var elOverflowY = this.elStyles.overflowY;
                this.contentEl.style.padding = "".concat(this.elStyles.paddingTop, " ").concat(this.elStyles.paddingRight, " ").concat(this.elStyles.paddingBottom, " ").concat(this.elStyles.paddingLeft);
                this.wrapperEl.style.margin = "-".concat(this.elStyles.paddingTop, " -").concat(this.elStyles.paddingRight, " -").concat(this.elStyles.paddingBottom, " -").concat(this.elStyles.paddingLeft);
                var contentElScrollHeight = this.contentEl.scrollHeight;
                var contentElScrollWidth = this.contentEl.scrollWidth;
                this.contentWrapperEl.style.height = isHeightAuto ? "auto" : "100%";
                this.placeholderEl.style.width = isWidthAuto ? "".concat(contentElOffsetWidth || contentElScrollWidth, "px") : "auto";
                this.placeholderEl.style.height = "".concat(contentElScrollHeight, "px");
                var contentWrapperElOffsetHeight = this.contentWrapperEl.offsetHeight;
                this.axis.x.isOverflowing = contentElOffsetWidth !== 0 && contentElScrollWidth > contentElOffsetWidth;
                this.axis.y.isOverflowing = contentElScrollHeight > contentWrapperElOffsetHeight;
                this.axis.x.isOverflowing = elOverflowX === "hidden" ? false : this.axis.x.isOverflowing;
                this.axis.y.isOverflowing = elOverflowY === "hidden" ? false : this.axis.y.isOverflowing;
                this.axis.x.forceVisible = this.options.forceVisible === "x" || this.options.forceVisible === true;
                this.axis.y.forceVisible = this.options.forceVisible === "y" || this.options.forceVisible === true;
                this.hideNativeScrollbar();
                var offsetForXScrollbar = this.axis.x.isOverflowing ? this.scrollbarWidth : 0;
                var offsetForYScrollbar = this.axis.y.isOverflowing ? this.scrollbarWidth : 0;
                this.axis.x.isOverflowing = this.axis.x.isOverflowing && contentElScrollWidth > contentWrapperElOffsetWidth - offsetForYScrollbar;
                this.axis.y.isOverflowing = this.axis.y.isOverflowing && contentElScrollHeight > contentWrapperElOffsetHeight - offsetForXScrollbar;
                this.axis.x.scrollbar.size = this.getScrollbarSize("x");
                this.axis.y.scrollbar.size = this.getScrollbarSize("y");
                if (this.axis.x.scrollbar.el)
                    this.axis.x.scrollbar.el.style.width = "".concat(this.axis.x.scrollbar.size, "px");
                if (this.axis.y.scrollbar.el)
                    this.axis.y.scrollbar.el.style.height = "".concat(this.axis.y.scrollbar.size, "px");
                this.positionScrollbar("x");
                this.positionScrollbar("y");
                this.toggleTrackVisibility("x");
                this.toggleTrackVisibility("y");
                if (this.vwvLayoutPass < 2 && this.contentWrapperEl && (vwvBeforeWidth !== this.contentWrapperEl.offsetWidth || vwvBeforeHeight !== this.contentWrapperEl.offsetHeight)) {
                    this.vwvLayoutPass += 1;
                    this.recalculate();
                    this.vwvLayoutPass -= 1;
                }
            };
            /**
             * Calculate scrollbar size
             */
            VWVSimpleBarCore.prototype.getScrollbarSize = function (axis) {
                if (axis === void 0) { axis = "y"; }
                var _a, _b;
                if (!this.axis[axis].isOverflowing || !this.contentEl) {
                    return 0;
                }
                var contentSize = this.contentEl[this.axis[axis].scrollSizeAttr];
                var trackSize = (_b = (_a = this.axis[axis].track.el) == null ? void 0 : _a[this.axis[axis].offsetSizeAttr]) != null ? _b : 0;
                var scrollbarRatio = trackSize / contentSize;
                var scrollbarSize;
                scrollbarSize = Math.max(~~(scrollbarRatio * trackSize), this.options.scrollbarMinSize);
                if (this.options.scrollbarMaxSize) {
                    scrollbarSize = Math.min(scrollbarSize, this.options.scrollbarMaxSize);
                }
                return scrollbarSize;
            };
            VWVSimpleBarCore.prototype.positionScrollbar = function (axis) {
                if (axis === void 0) { axis = "y"; }
                var _a, _b, _c;
                var scrollbar = this.axis[axis].scrollbar;
                if (!this.axis[axis].isOverflowing || !this.contentWrapperEl || !scrollbar.el || !this.elStyles) {
                    return;
                }
                var contentSize = this.contentWrapperEl[this.axis[axis].scrollSizeAttr];
                var trackSize = ((_a = this.axis[axis].track.el) == null ? void 0 : _a[this.axis[axis].offsetSizeAttr]) || 0;
                var hostSize = parseInt(this.elStyles[this.axis[axis].sizeAttr], 10);
                var scrollOffset = this.contentWrapperEl[this.axis[axis].scrollOffsetAttr];
                scrollOffset = axis === "x" && this.isRtl && ((_b = VWVSimpleBarCore.getRtlHelpers()) == null ? void 0 : _b.isScrollOriginAtZero) ? -scrollOffset : scrollOffset;
                if (axis === "x" && this.isRtl) {
                    scrollOffset = ((_c = VWVSimpleBarCore.getRtlHelpers()) == null ? void 0 : _c.isScrollingToNegative) ? scrollOffset : -scrollOffset;
                }
                var scrollPourcent = scrollOffset / (contentSize - hostSize);
                var handleOffset = ~~((trackSize - scrollbar.size) * scrollPourcent);
                handleOffset = axis === "x" && this.isRtl ? -handleOffset + (trackSize - scrollbar.size) : handleOffset;
                scrollbar.el.style.transform = axis === "x" ? "translate3d(".concat(handleOffset, "px, 0, 0)") : "translate3d(0, ".concat(handleOffset, "px, 0)");
            };
            VWVSimpleBarCore.prototype.toggleTrackVisibility = function (axis) {
                if (axis === void 0) { axis = "y"; }
                var track = this.axis[axis].track.el;
                var scrollbar = this.axis[axis].scrollbar.el;
                if (!track || !scrollbar || !this.contentWrapperEl)
                    return;
                if (this.axis[axis].isOverflowing || this.axis[axis].forceVisible) {
                    track.style.visibility = "visible";
                    this.contentWrapperEl.style[this.axis[axis].overflowAttr] = "scroll";
                    this.el.classList.add("".concat(this.classNames.scrollable, "-").concat(axis));
                }
                else {
                    track.style.visibility = "hidden";
                    this.contentWrapperEl.style[this.axis[axis].overflowAttr] = "hidden";
                    this.el.classList.remove("".concat(this.classNames.scrollable, "-").concat(axis));
                }
                if (this.axis[axis].isOverflowing) {
                    scrollbar.style.display = "block";
                }
                else {
                    scrollbar.style.display = "none";
                }
            };
            VWVSimpleBarCore.prototype.showScrollbar = function (axis) {
                if (axis === void 0) { axis = "y"; }
                if (this.axis[axis].isOverflowing && !this.axis[axis].scrollbar.isVisible) {
                    addClasses2(this.axis[axis].scrollbar.el, this.classNames.visible);
                    this.axis[axis].scrollbar.isVisible = true;
                }
            };
            VWVSimpleBarCore.prototype.hideScrollbar = function (axis) {
                if (axis === void 0) { axis = "y"; }
                if (this.isDragging)
                    return;
                if (this.axis[axis].isOverflowing && this.axis[axis].scrollbar.isVisible) {
                    removeClasses2(this.axis[axis].scrollbar.el, this.classNames.visible);
                    this.axis[axis].scrollbar.isVisible = false;
                }
            };
            VWVSimpleBarCore.prototype.hideNativeScrollbar = function () {
                if (!this.offsetEl)
                    return;
                this.offsetEl.style[this.isRtl ? "left" : "right"] = this.axis.y.isOverflowing || this.axis.y.forceVisible ? "-".concat(this.scrollbarWidth, "px") : "0px";
                this.offsetEl.style.bottom = this.axis.x.isOverflowing || this.axis.x.forceVisible ? "-".concat(this.scrollbarWidth, "px") : "0px";
            };
            VWVSimpleBarCore.prototype.onMouseMoveForAxis = function (axis) {
                if (axis === void 0) { axis = "y"; }
                var currentAxis = this.axis[axis];
                if (!currentAxis.track.el || !currentAxis.scrollbar.el)
                    return;
                currentAxis.track.rect = currentAxis.track.el.getBoundingClientRect();
                currentAxis.scrollbar.rect = currentAxis.scrollbar.el.getBoundingClientRect();
                if (this.isWithinBounds(currentAxis.track.rect)) {
                    this.showScrollbar(axis);
                    addClasses2(currentAxis.track.el, this.classNames.hover);
                    if (this.isWithinBounds(currentAxis.scrollbar.rect)) {
                        addClasses2(currentAxis.scrollbar.el, this.classNames.hover);
                    }
                    else {
                        removeClasses2(currentAxis.scrollbar.el, this.classNames.hover);
                    }
                }
                else {
                    removeClasses2(currentAxis.track.el, this.classNames.hover);
                    if (this.options.autoHide) {
                        this.hideScrollbar(axis);
                    }
                }
            };
            VWVSimpleBarCore.prototype.onMouseLeaveForAxis = function (axis) {
                if (axis === void 0) { axis = "y"; }
                removeClasses2(this.axis[axis].track.el, this.classNames.hover);
                removeClasses2(this.axis[axis].scrollbar.el, this.classNames.hover);
                if (this.options.autoHide) {
                    this.hideScrollbar(axis);
                }
            };
            /**
             * on scrollbar handle drag movement starts
             */
            VWVSimpleBarCore.prototype.onDragStart = function (e, axis) {
                if (axis === void 0) { axis = "y"; }
                var _a;
                this.isDragging = true;
                var elDocument = getElementDocument2(this.el);
                var elWindow = getElementWindow2(this.el);
                var scrollbar = this.axis[axis].scrollbar;
                var eventOffset = axis === "y" ? e.pageY : e.pageX;
                this.axis[axis].dragOffset = eventOffset - (((_a = scrollbar.rect) == null ? void 0 : _a[this.axis[axis].offsetAttr]) || 0);
                this.draggedAxis = axis;
                addClasses2(this.el, this.classNames.dragging);
                elDocument.addEventListener("mousemove", this.drag, true);
                elDocument.addEventListener("mouseup", this.onEndDrag, true);
                if (this.removePreventClickId === null) {
                    elDocument.addEventListener("click", this.preventClick, true);
                    elDocument.addEventListener("dblclick", this.preventClick, true);
                }
                else {
                    elWindow.clearTimeout(this.removePreventClickId);
                    this.removePreventClickId = null;
                }
            };
            VWVSimpleBarCore.prototype.onTrackClick = function (e, axis) {
                var _this = this;
                if (axis === void 0) { axis = "y"; }
                var _a, _b, _c, _d;
                var currentAxis = this.axis[axis];
                if (!this.options.clickOnTrack || !currentAxis.scrollbar.el || !this.contentWrapperEl)
                    return;
                e.preventDefault();
                var elWindow = getElementWindow2(this.el);
                this.axis[axis].scrollbar.rect = currentAxis.scrollbar.el.getBoundingClientRect();
                var scrollbar = this.axis[axis].scrollbar;
                var scrollbarOffset = (_b = (_a = scrollbar.rect) == null ? void 0 : _a[this.axis[axis].offsetAttr]) != null ? _b : 0;
                var hostSize = parseInt((_d = (_c = this.elStyles) == null ? void 0 : _c[this.axis[axis].sizeAttr]) != null ? _d : "0px", 10);
                var scrolled = this.contentWrapperEl[this.axis[axis].scrollOffsetAttr];
                var t = axis === "y" ? this.mouseY - scrollbarOffset : this.mouseX - scrollbarOffset;
                var dir = t < 0 ? -1 : 1;
                var scrollSize = dir === -1 ? scrolled - hostSize : scrolled + hostSize;
                var speed = 40;
                var scrollTo = function () {
                    if (!_this.contentWrapperEl)
                        return;
                    if (dir === -1) {
                        if (scrolled > scrollSize) {
                            scrolled -= speed;
                            _this.contentWrapperEl[_this.axis[axis].scrollOffsetAttr] = scrolled;
                            elWindow.requestAnimationFrame(scrollTo);
                        }
                    }
                    else {
                        if (scrolled < scrollSize) {
                            scrolled += speed;
                            _this.contentWrapperEl[_this.axis[axis].scrollOffsetAttr] = scrolled;
                            elWindow.requestAnimationFrame(scrollTo);
                        }
                    }
                };
                scrollTo();
            };
            /**
             * Getter for content element
             */
            VWVSimpleBarCore.prototype.getContentElement = function () {
                return this.contentEl;
            };
            /**
             * Getter for original scrolling element
             */
            VWVSimpleBarCore.prototype.getScrollElement = function () {
                return this.contentWrapperEl;
            };
            VWVSimpleBarCore.prototype.removeListeners = function () {
                var elWindow = getElementWindow2(this.el);
                var elDocument = getElementDocument2(this.el);
                elDocument.removeEventListener("mousemove", this.drag, true);
                elDocument.removeEventListener("mouseup", this.onEndDrag, true);
                elDocument.removeEventListener("click", this.preventClick, true);
                elDocument.removeEventListener("dblclick", this.preventClick, true);
                if (this.removePreventClickId !== null) {
                    elWindow.clearTimeout(this.removePreventClickId);
                    this.removePreventClickId = null;
                }
                this.isDragging = false;
                this.draggedAxis = void 0;
                removeClasses2(this.el, this.classNames.dragging);
                this.el.removeEventListener("mouseenter", this.onMouseEnter);
                this.el.removeEventListener("pointerdown", this.onPointerEvent, true);
                this.el.removeEventListener("mousemove", this.onMouseMove);
                this.el.removeEventListener("mouseleave", this.onMouseLeave);
                if (this.contentWrapperEl) {
                    this.contentWrapperEl.removeEventListener("scroll", this.onScroll);
                }
                elWindow.removeEventListener("resize", this.onWindowResize);
                if (this.mutationObserver) {
                    this.mutationObserver.disconnect();
                }
                if (this.resizeObserver) {
                    this.resizeObserver.disconnect();
                }
                this.onMouseMove.cancel();
                this.onWindowResize.cancel();
                this.onStopScrolling.cancel();
                this.onMouseEntered.cancel();
            };
            /**
             * Remove all listeners from DOM nodes
             */
            VWVSimpleBarCore.prototype.unMount = function () {
                this.removeListeners();
            };
            /**
             * Check if mouse is within bounds
             */
            VWVSimpleBarCore.prototype.isWithinBounds = function (bbox) {
                return this.mouseX >= bbox.left && this.mouseX <= bbox.left + bbox.width && this.mouseY >= bbox.top && this.mouseY <= bbox.top + bbox.height;
            };
            /**
             * Find element children matches query
             */
            VWVSimpleBarCore.prototype.findChild = function (el, query) {
                var matches = el.matches || el.webkitMatchesSelector || el.mozMatchesSelector || el.msMatchesSelector;
                return Array.prototype.filter.call(el.children, function (child) { return matches.call(child, query); })[0];
            };
            return VWVSimpleBarCore;
        }());
        __publicField(VWVSimpleBarCore, "rtlHelpers", null);
        __publicField(VWVSimpleBarCore, "defaultOptions", {
            forceVisible: false,
            clickOnTrack: true,
            scrollbarMinSize: 25,
            scrollbarMaxSize: 0,
            ariaLabel: "scrollable content",
            tabIndex: 0,
            classNames: {
                contentEl: "simplebar-content",
                contentWrapper: "simplebar-content-wrapper",
                offset: "simplebar-offset",
                mask: "simplebar-mask",
                wrapper: "simplebar-wrapper",
                placeholder: "simplebar-placeholder",
                scrollbar: "simplebar-scrollbar",
                track: "simplebar-track",
                heightAutoObserverWrapperEl: "simplebar-height-auto-observer-wrapper",
                heightAutoObserverEl: "simplebar-height-auto-observer",
                visible: "simplebar-visible",
                horizontal: "simplebar-horizontal",
                vertical: "simplebar-vertical",
                hover: "simplebar-hover",
                dragging: "simplebar-dragging",
                scrolling: "simplebar-scrolling",
                scrollable: "simplebar-scrollable",
                mouseEntered: "simplebar-mouse-entered"
            },
            scrollableNode: null,
            contentNode: null,
            autoHide: true
        });
        /**
         * Static functions
         */
        __publicField(VWVSimpleBarCore, "getOptions", getOptions2);
        __publicField(VWVSimpleBarCore, "helpers", helpers_exports);
        var SimpleBarCore = VWVSimpleBarCore;
        // wrapper.ts
        var _l = SimpleBarCore.helpers, getOptions3 = _l.getOptions, addClasses3 = _l.addClasses;
        var VWVSimpleBar = /** @class */ (function (_super) {
            __extends(VWVSimpleBar, _super);
            function VWVSimpleBar() {
                var args = [];
                for (var _l = 0; _l < arguments.length; _l++) {
                    args[_l] = arguments[_l];
                }
                var _this = _super.apply(this, args) || this;
                VWVSimpleBar.instances.set(args[0], _this);
                return _this;
            }
            VWVSimpleBar.initDOMLoadedElements = function () {
                document.removeEventListener("DOMContentLoaded", this.initDOMLoadedElements);
                window.removeEventListener("load", this.initDOMLoadedElements);
                Array.prototype.forEach.call(document.querySelectorAll("[data-simplebar]"), function (el) {
                    if (el.getAttribute("data-simplebar") !== "init" && !VWVSimpleBar.instances.has(el))
                        new VWVSimpleBar(el, getOptions3(el.attributes));
                });
            };
            VWVSimpleBar.removeObserver = function () {
                if (VWVSimpleBar.globalObserver) {
                    VWVSimpleBar.globalObserver.disconnect();
                }
            };
            VWVSimpleBar.prototype.initDOM = function () {
                var _this = this;
                if (!Array.prototype.filter.call(this.el.children, function (child) { return child.classList.contains(_this.classNames.wrapper); }).length) {
                    this.wrapperEl = document.createElement("div");
                    this.contentWrapperEl = document.createElement("div");
                    this.offsetEl = document.createElement("div");
                    this.maskEl = document.createElement("div");
                    this.contentEl = document.createElement("div");
                    this.placeholderEl = document.createElement("div");
                    this.heightAutoObserverWrapperEl = document.createElement("div");
                    this.heightAutoObserverEl = document.createElement("div");
                    addClasses3(this.wrapperEl, this.classNames.wrapper);
                    addClasses3(this.contentWrapperEl, this.classNames.contentWrapper);
                    addClasses3(this.offsetEl, this.classNames.offset);
                    addClasses3(this.maskEl, this.classNames.mask);
                    addClasses3(this.contentEl, this.classNames.contentEl);
                    addClasses3(this.placeholderEl, this.classNames.placeholder);
                    addClasses3(this.heightAutoObserverWrapperEl, this.classNames.heightAutoObserverWrapperEl);
                    addClasses3(this.heightAutoObserverEl, this.classNames.heightAutoObserverEl);
                    while (this.el.firstChild) {
                        this.contentEl.appendChild(this.el.firstChild);
                    }
                    this.contentWrapperEl.appendChild(this.contentEl);
                    this.offsetEl.appendChild(this.contentWrapperEl);
                    this.maskEl.appendChild(this.offsetEl);
                    this.heightAutoObserverWrapperEl.appendChild(this.heightAutoObserverEl);
                    this.wrapperEl.appendChild(this.heightAutoObserverWrapperEl);
                    this.wrapperEl.appendChild(this.maskEl);
                    this.wrapperEl.appendChild(this.placeholderEl);
                    this.el.appendChild(this.wrapperEl);
                    if (this.contentWrapperEl) {
                        this.contentWrapperEl.setAttribute("tabindex", this.options.tabIndex.toString());
                    }
                    if (this.contentWrapperEl) {
                        this.contentWrapperEl.setAttribute("role", "region");
                    }
                    if (this.contentWrapperEl) {
                        this.contentWrapperEl.setAttribute("aria-label", this.options.ariaLabel);
                    }
                }
                if (!this.axis.x.track.el || !this.axis.y.track.el) {
                    var track = document.createElement("div");
                    var scrollbar = document.createElement("div");
                    addClasses3(track, this.classNames.track);
                    addClasses3(scrollbar, this.classNames.scrollbar);
                    track.appendChild(scrollbar);
                    this.axis.x.track.el = track.cloneNode(true);
                    addClasses3(this.axis.x.track.el, this.classNames.horizontal);
                    this.axis.y.track.el = track.cloneNode(true);
                    addClasses3(this.axis.y.track.el, this.classNames.vertical);
                    this.el.appendChild(this.axis.x.track.el);
                    this.el.appendChild(this.axis.y.track.el);
                }
                SimpleBarCore.prototype.initDOM.call(this);
                this.el.setAttribute("data-simplebar", "init");
            };
            VWVSimpleBar.prototype.unMount = function () {
                SimpleBarCore.prototype.unMount.call(this);
                VWVSimpleBar.instances.delete(this.el);
            };
            VWVSimpleBar.initHtmlApi = function () {
                this.initDOMLoadedElements = this.initDOMLoadedElements.bind(this);
                if (typeof MutationObserver !== "undefined") {
                    this.globalObserver = new MutationObserver(VWVSimpleBar.handleMutations);
                    this.globalObserver.observe(document, { childList: true, subtree: true });
                }
                if (document.readyState === "complete" || // @ts-ignore: IE specific
                    document.readyState !== "loading" && !document.documentElement.doScroll) {
                    window.setTimeout(this.initDOMLoadedElements);
                }
                else {
                    document.addEventListener("DOMContentLoaded", this.initDOMLoadedElements);
                    window.addEventListener("load", this.initDOMLoadedElements);
                }
            };
            VWVSimpleBar.handleMutations = function (mutations) {
                mutations.forEach(function (mutation) {
                    mutation.addedNodes.forEach(function (addedNode) {
                        if (addedNode.nodeType === 1) {
                            if (addedNode.hasAttribute("data-simplebar")) {
                                if (!VWVSimpleBar.instances.has(addedNode) && document.documentElement.contains(addedNode)) {
                                    new VWVSimpleBar(addedNode, getOptions3(addedNode.attributes));
                                }
                            }
                            else {
                                addedNode.querySelectorAll("[data-simplebar]").forEach(function (el) {
                                    if (el.getAttribute("data-simplebar") !== "init" && !VWVSimpleBar.instances.has(el) && document.documentElement.contains(el))
                                        new VWVSimpleBar(el, getOptions3(el.attributes));
                                });
                            }
                        }
                    });
                    mutation.removedNodes.forEach(function (removedNode) {
                        if (removedNode.nodeType === 1) {
                            if (removedNode.getAttribute("data-simplebar") === "init") {
                                var instance = VWVSimpleBar.instances.get(removedNode);
                                if (!document.documentElement.contains(removedNode) && instance) {
                                    instance.unMount();
                                }
                            }
                            else {
                                Array.prototype.forEach.call(removedNode.querySelectorAll('[data-simplebar="init"]'), function (el) {
                                    var instance = VWVSimpleBar.instances.get(el);
                                    if (!document.documentElement.contains(el) && instance) {
                                        instance.unMount();
                                    }
                                });
                            }
                        }
                    });
                });
            };
            return VWVSimpleBar;
        }(SimpleBarCore));
        __publicField(VWVSimpleBar, "globalObserver");
        __publicField(VWVSimpleBar, "instances", /* @__PURE__ */ new WeakMap());
        var SimpleBar = VWVSimpleBar;
        // entry.ts
        window.VWVSimpleBar = SimpleBar;
    })();
}());

}());
