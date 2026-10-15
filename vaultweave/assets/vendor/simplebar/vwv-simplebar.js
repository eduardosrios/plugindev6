/*! SimpleBar 6.3.3 / simplebar-core 1.3.2 maintained VaultWeave preview build.
 * Upstream: https://github.com/Grsmto/simplebar, MIT, Jonathan Nicol / Adrien Denat.
 * Uses the explicitly enqueued WordPress core lodash debounce/throttle API.
 * ES2015 supported-browser target. Unminified. Native scrolling is retained.
 * Full notices and exact maintained changes accompany this build.
 */
(function () {
'use strict';
if (!window.lodash || typeof window.lodash.debounce !== 'function' || typeof window.lodash.throttle !== 'function') { return; }
(() => {
  var __defProp = Object.defineProperty;
  var __getOwnPropSymbols = Object.getOwnPropertySymbols;
  var __hasOwnProp = Object.prototype.hasOwnProperty;
  var __propIsEnum = Object.prototype.propertyIsEnumerable;
  var __defNormalProp = (obj, key, value) => key in obj ? __defProp(obj, key, { enumerable: true, configurable: true, writable: true, value }) : obj[key] = value;
  var __spreadValues = (a, b) => {
    for (var prop in b || (b = {}))
      if (__hasOwnProp.call(b, prop))
        __defNormalProp(a, prop, b[prop]);
    if (__getOwnPropSymbols)
      for (var symbol of __getOwnPropSymbols(b)) {
        if (__propIsEnum.call(b, symbol))
          __defNormalProp(a, symbol, b[symbol]);
      }
    return a;
  };
  var __export = (target, all) => {
    for (var name in all)
      __defProp(target, name, { get: all[name], enumerable: true });
  };
  var __publicField = (obj, key, value) => __defNormalProp(obj, typeof key !== "symbol" ? key + "" : key, value);

  // wordpress-core:lodash-es/debounce.js
  var method = window.lodash.debounce;
  var debounce_default = method;

  // wordpress-core:lodash-es/throttle.js
  var method2 = window.lodash.throttle;
  var throttle_default = method2;

  // helpers.ts
  var helpers_exports = {};
  __export(helpers_exports, {
    addClasses: () => addClasses,
    canUseDOM: () => canUseDOM,
    classNamesToQuery: () => classNamesToQuery,
    getElementDocument: () => getElementDocument,
    getElementWindow: () => getElementWindow,
    getOptions: () => getOptions,
    removeClasses: () => removeClasses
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
  var getOptions = function(obj) {
    const initialObj = {};
    const options = Array.prototype.reduce.call(
      obj,
      (acc, attribute) => {
        const option = attribute.name.match(/data-simplebar-(.+)/);
        if (option) {
          const key = option[1].replace(
            /\W+(.)/g,
            (_, chr) => chr.toUpperCase()
          );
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
      },
      initialObj
    );
    return options;
  };
  function addClasses(el, classes) {
    if (!el) return;
    el.classList.add(...classes.split(" "));
  }
  function removeClasses(el, classes) {
    if (!el) return;
    classes.split(" ").forEach((className) => {
      el.classList.remove(className);
    });
  }
  function classNamesToQuery(classNames) {
    return `.${classNames.split(" ").join(".")}`;
  }
  var canUseDOM = !!(typeof window !== "undefined" && window.document && window.document.createElement);

  // scrollbar-width.ts
  var cachedScrollbarWidth = null;
  var cachedDevicePixelRatio = null;
  if (canUseDOM) {
    window.addEventListener("resize", () => {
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
      const body = document.body;
      const box = document.createElement("div");
      box.classList.add("vwv-simplebar-hide-scrollbar");
      body.appendChild(box);
      const width = box.getBoundingClientRect().right;
      body.removeChild(box);
      cachedScrollbarWidth = width;
    }
    return cachedScrollbarWidth;
  }

  // index.ts
  var {
    getElementWindow: getElementWindow2,
    getElementDocument: getElementDocument2,
    getOptions: getOptions2,
    addClasses: addClasses2,
    removeClasses: removeClasses2,
    classNamesToQuery: classNamesToQuery2
  } = helpers_exports;
  var _SimpleBarCore = class _SimpleBarCore {
    constructor(element, options = {}) {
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
      __publicField(this, "onMouseMove", () => {
      });
      __publicField(this, "onWindowResize", () => {
      });
      __publicField(this, "onStopScrolling", () => {
      });
      __publicField(this, "onMouseEntered", () => {
      });
      /**
       * On scroll event handling
       */
      __publicField(this, "onScroll", () => {
        const elWindow = getElementWindow2(this.el);
        if (!this.scrollXTicking) {
          elWindow.requestAnimationFrame(this.scrollX);
          this.scrollXTicking = true;
        }
        if (!this.scrollYTicking) {
          elWindow.requestAnimationFrame(this.scrollY);
          this.scrollYTicking = true;
        }
        if (!this.isScrolling) {
          this.isScrolling = true;
          addClasses2(this.el, this.classNames.scrolling);
        }
        this.showScrollbar("x");
        this.showScrollbar("y");
        this.onStopScrolling();
      });
      __publicField(this, "scrollX", () => {
        if (this.axis.x.isOverflowing) {
          this.positionScrollbar("x");
        }
        this.scrollXTicking = false;
      });
      __publicField(this, "scrollY", () => {
        if (this.axis.y.isOverflowing) {
          this.positionScrollbar("y");
        }
        this.scrollYTicking = false;
      });
      __publicField(this, "_onStopScrolling", () => {
        removeClasses2(this.el, this.classNames.scrolling);
        if (this.options.autoHide) {
          this.hideScrollbar("x");
          this.hideScrollbar("y");
        }
        this.isScrolling = false;
      });
      __publicField(this, "onMouseEnter", () => {
        if (!this.isMouseEntering) {
          addClasses2(this.el, this.classNames.mouseEntered);
          this.showScrollbar("x");
          this.showScrollbar("y");
          this.isMouseEntering = true;
        }
        this.onMouseEntered();
      });
      __publicField(this, "_onMouseEntered", () => {
        removeClasses2(this.el, this.classNames.mouseEntered);
        if (this.options.autoHide) {
          this.hideScrollbar("x");
          this.hideScrollbar("y");
        }
        this.isMouseEntering = false;
      });
      __publicField(this, "_onMouseMove", (e) => {
        this.mouseX = e.clientX;
        this.mouseY = e.clientY;
        if (this.axis.x.isOverflowing || this.axis.x.forceVisible) {
          this.onMouseMoveForAxis("x");
        }
        if (this.axis.y.isOverflowing || this.axis.y.forceVisible) {
          this.onMouseMoveForAxis("y");
        }
      });
      __publicField(this, "onMouseLeave", () => {
        this.onMouseMove.cancel();
        if (this.axis.x.isOverflowing || this.axis.x.forceVisible) {
          this.onMouseLeaveForAxis("x");
        }
        if (this.axis.y.isOverflowing || this.axis.y.forceVisible) {
          this.onMouseLeaveForAxis("y");
        }
        this.mouseX = -1;
        this.mouseY = -1;
      });
      __publicField(this, "_onWindowResize", () => {
        this.scrollbarWidth = this.getScrollbarWidth();
        this.hideNativeScrollbar();
      });
      __publicField(this, "onPointerEvent", (e) => {
        if (!this.axis.x.track.el || !this.axis.y.track.el || !this.axis.x.scrollbar.el || !this.axis.y.scrollbar.el)
          return;
        let isWithinTrackXBounds, isWithinTrackYBounds;
        this.axis.x.track.rect = this.axis.x.track.el.getBoundingClientRect();
        this.axis.y.track.rect = this.axis.y.track.el.getBoundingClientRect();
        if (this.axis.x.isOverflowing || this.axis.x.forceVisible) {
          isWithinTrackXBounds = this.isWithinBounds(this.axis.x.track.rect);
        }
        if (this.axis.y.isOverflowing || this.axis.y.forceVisible) {
          isWithinTrackYBounds = this.isWithinBounds(this.axis.y.track.rect);
        }
        if (isWithinTrackXBounds || isWithinTrackYBounds) {
          e.stopPropagation();
          if (e.type === "pointerdown" && e.pointerType !== "touch") {
            if (isWithinTrackXBounds) {
              this.axis.x.scrollbar.rect = this.axis.x.scrollbar.el.getBoundingClientRect();
              if (this.isWithinBounds(this.axis.x.scrollbar.rect)) {
                this.onDragStart(e, "x");
              } else {
                this.onTrackClick(e, "x");
              }
            }
            if (isWithinTrackYBounds) {
              this.axis.y.scrollbar.rect = this.axis.y.scrollbar.el.getBoundingClientRect();
              if (this.isWithinBounds(this.axis.y.scrollbar.rect)) {
                this.onDragStart(e, "y");
              } else {
                this.onTrackClick(e, "y");
              }
            }
          }
        }
      });
      /**
       * Drag scrollbar handle
       */
      __publicField(this, "drag", (e) => {
        var _a, _b, _c, _d, _e, _f, _g, _h, _i, _j, _k;
        if (!this.draggedAxis || !this.contentWrapperEl) return;
        let eventOffset;
        const track = this.axis[this.draggedAxis].track;
        const trackSize = (_b = (_a = track.rect) == null ? void 0 : _a[this.axis[this.draggedAxis].sizeAttr]) != null ? _b : 0;
        const scrollbar = this.axis[this.draggedAxis].scrollbar;
        const contentSize = (_d = (_c = this.contentWrapperEl) == null ? void 0 : _c[this.axis[this.draggedAxis].scrollSizeAttr]) != null ? _d : 0;
        const hostSize = parseInt(
          (_f = (_e = this.elStyles) == null ? void 0 : _e[this.axis[this.draggedAxis].sizeAttr]) != null ? _f : "0px",
          10
        );
        e.preventDefault();
        e.stopPropagation();
        if (this.draggedAxis === "y") {
          eventOffset = e.pageY;
        } else {
          eventOffset = e.pageX;
        }
        let dragPos = eventOffset - ((_h = (_g = track.rect) == null ? void 0 : _g[this.axis[this.draggedAxis].offsetAttr]) != null ? _h : 0) - this.axis[this.draggedAxis].dragOffset;
        dragPos = this.draggedAxis === "x" && this.isRtl ? ((_j = (_i = track.rect) == null ? void 0 : _i[this.axis[this.draggedAxis].sizeAttr]) != null ? _j : 0) - scrollbar.size - dragPos : dragPos;
        const dragPerc = dragPos / (trackSize - scrollbar.size);
        let scrollPos = dragPerc * (contentSize - hostSize);
        if (this.draggedAxis === "x" && this.isRtl) {
          scrollPos = ((_k = _SimpleBarCore.getRtlHelpers()) == null ? void 0 : _k.isScrollingToNegative) ? -scrollPos : scrollPos;
        }
        this.contentWrapperEl[this.axis[this.draggedAxis].scrollOffsetAttr] = scrollPos;
      });
      /**
       * End scroll handle drag
       */
      __publicField(this, "onEndDrag", (e) => {
        this.isDragging = false;
        const elDocument = getElementDocument2(this.el);
        const elWindow = getElementWindow2(this.el);
        e.preventDefault();
        e.stopPropagation();
        removeClasses2(this.el, this.classNames.dragging);
        this.onStopScrolling();
        elDocument.removeEventListener("mousemove", this.drag, true);
        elDocument.removeEventListener("mouseup", this.onEndDrag, true);
        this.removePreventClickId = elWindow.setTimeout(() => {
          elDocument.removeEventListener("click", this.preventClick, true);
          elDocument.removeEventListener("dblclick", this.preventClick, true);
          this.removePreventClickId = null;
        });
      });
      /**
       * Handler to ignore click events during drag
       */
      __publicField(this, "preventClick", (e) => {
        e.preventDefault();
        e.stopPropagation();
      });
      this.el = element;
      this.options = __spreadValues(__spreadValues({}, _SimpleBarCore.defaultOptions), options);
      this.classNames = __spreadValues(__spreadValues({}, _SimpleBarCore.defaultOptions.classNames), options.classNames);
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
        throw new Error(
          `Argument passed to SimpleBar must be an HTML element instead of ${this.el}`
        );
      }
      this.onMouseMove = throttle_default(this._onMouseMove, 64);
      this.onWindowResize = debounce_default(this._onWindowResize, 64, { leading: true });
      this.onStopScrolling = debounce_default(
        this._onStopScrolling,
        this.stopScrollDelay
      );
      this.onMouseEntered = debounce_default(this._onMouseEntered, this.stopScrollDelay);
      this.init();
    }
    /**
     * Helper to fix browsers inconsistency on RTL:
     *  - Firefox inverts the scrollbar initial position
     *  - IE11 inverts both scrollbar position and scrolling offset
     * Directly inspired by @KingSora's OverlayScrollbars https://github.com/KingSora/OverlayScrollbars/blob/master/js/OverlayScrollbars.js#L1634
     */
    static getRtlHelpers() {
      if (_SimpleBarCore.rtlHelpers) {
        return _SimpleBarCore.rtlHelpers;
      }
      const dummyDiv = document.createElement("div");
      dummyDiv.innerHTML = '<div class="vwv-simplebar-dummy-scrollbar-size"><div></div></div>';
      const scrollbarDummyEl = dummyDiv.firstElementChild;
      const dummyChild = scrollbarDummyEl == null ? void 0 : scrollbarDummyEl.firstElementChild;
      if (!dummyChild) return null;
      document.body.appendChild(scrollbarDummyEl);
      scrollbarDummyEl.scrollLeft = 0;
      const dummyContainerOffset = _SimpleBarCore.getOffset(scrollbarDummyEl);
      const dummyChildOffset = _SimpleBarCore.getOffset(dummyChild);
      scrollbarDummyEl.scrollLeft = -999;
      const dummyChildOffsetAfterScroll = _SimpleBarCore.getOffset(dummyChild);
      document.body.removeChild(scrollbarDummyEl);
      _SimpleBarCore.rtlHelpers = {
        // determines if the scrolling is responding with negative values
        isScrollOriginAtZero: dummyContainerOffset.left !== dummyChildOffset.left,
        // determines if the origin scrollbar position is inverted or not (positioned on left or right)
        isScrollingToNegative: dummyChildOffset.left !== dummyChildOffsetAfterScroll.left
      };
      return _SimpleBarCore.rtlHelpers;
    }
    getScrollbarWidth() {
      try {
        if (this.contentWrapperEl && getComputedStyle(this.contentWrapperEl, "::-webkit-scrollbar").display === "none" || "scrollbarWidth" in document.documentElement.style || "-ms-overflow-style" in document.documentElement.style) {
          return 0;
        } else {
          return scrollbarWidth();
        }
      } catch (e) {
        return scrollbarWidth();
      }
    }
    static getOffset(el) {
      const rect = el.getBoundingClientRect();
      const elDocument = getElementDocument2(el);
      const elWindow = getElementWindow2(el);
      return {
        top: rect.top + (elWindow.pageYOffset || elDocument.documentElement.scrollTop),
        left: rect.left + (elWindow.pageXOffset || elDocument.documentElement.scrollLeft)
      };
    }
    init() {
      if (canUseDOM) {
        this.initDOM();
        this.rtlHelpers = _SimpleBarCore.getRtlHelpers();
        this.scrollbarWidth = this.getScrollbarWidth();
        this.recalculate();
        this.initListeners();
      }
    }
    initDOM() {
      var _a, _b;
      this.wrapperEl = this.el.querySelector(
        classNamesToQuery2(this.classNames.wrapper)
      );
      this.contentWrapperEl = this.options.scrollableNode || this.el.querySelector(classNamesToQuery2(this.classNames.contentWrapper));
      this.contentEl = this.options.contentNode || this.el.querySelector(classNamesToQuery2(this.classNames.contentEl));
      this.offsetEl = this.el.querySelector(
        classNamesToQuery2(this.classNames.offset)
      );
      this.maskEl = this.el.querySelector(
        classNamesToQuery2(this.classNames.mask)
      );
      this.placeholderEl = this.findChild(
        this.wrapperEl,
        classNamesToQuery2(this.classNames.placeholder)
      );
      this.heightAutoObserverWrapperEl = this.el.querySelector(
        classNamesToQuery2(this.classNames.heightAutoObserverWrapperEl)
      );
      this.heightAutoObserverEl = this.el.querySelector(
        classNamesToQuery2(this.classNames.heightAutoObserverEl)
      );
      this.axis.x.track.el = this.findChild(
        this.el,
        `${classNamesToQuery2(this.classNames.track)}${classNamesToQuery2(
          this.classNames.horizontal
        )}`
      );
      this.axis.y.track.el = this.findChild(
        this.el,
        `${classNamesToQuery2(this.classNames.track)}${classNamesToQuery2(
          this.classNames.vertical
        )}`
      );
      this.axis.x.scrollbar.el = ((_a = this.axis.x.track.el) == null ? void 0 : _a.querySelector(
        classNamesToQuery2(this.classNames.scrollbar)
      )) || null;
      this.axis.y.scrollbar.el = ((_b = this.axis.y.track.el) == null ? void 0 : _b.querySelector(
        classNamesToQuery2(this.classNames.scrollbar)
      )) || null;
      if (!this.options.autoHide) {
        addClasses2(this.axis.x.scrollbar.el, this.classNames.visible);
        addClasses2(this.axis.y.scrollbar.el, this.classNames.visible);
      }
    }
    initListeners() {
      const elWindow = getElementWindow2(this.el);
      this.el.addEventListener("mouseenter", this.onMouseEnter);
      this.el.addEventListener("pointerdown", this.onPointerEvent, true);
      this.el.addEventListener("mousemove", this.onMouseMove);
      this.el.addEventListener("mouseleave", this.onMouseLeave);
      if (this.contentWrapperEl) {
        this.contentWrapperEl.addEventListener("scroll", this.onScroll);
      }
      elWindow.addEventListener("resize", this.onWindowResize);
      if (!this.contentEl) return;
      if (window.ResizeObserver) {
        let resizeObserverStarted = false;
        const resizeObserver = elWindow.ResizeObserver || window.ResizeObserver;
        this.resizeObserver = new resizeObserver(() => {
          if (!resizeObserverStarted) return;
          elWindow.requestAnimationFrame(() => {
            this.recalculate();
          });
        });
        this.resizeObserver.observe(this.el);
        this.resizeObserver.observe(this.contentEl);
        elWindow.requestAnimationFrame(() => {
          resizeObserverStarted = true;
        });
      }
      this.mutationObserver = new elWindow.MutationObserver(() => {
        elWindow.requestAnimationFrame(() => {
          this.recalculate();
        });
      });
      this.mutationObserver.observe(this.contentEl, {
        childList: true,
        subtree: true,
        characterData: true
      });
    }
    recalculate() {
      var _a, _b;
      const vwvBeforeWidth = (_a = this.contentWrapperEl) == null ? void 0 : _a.offsetWidth;
      const vwvBeforeHeight = (_b = this.contentWrapperEl) == null ? void 0 : _b.offsetHeight;
      if (!this.heightAutoObserverEl || !this.contentEl || !this.contentWrapperEl || !this.wrapperEl || !this.placeholderEl)
        return;
      const elWindow = getElementWindow2(this.el);
      this.elStyles = elWindow.getComputedStyle(this.el);
      this.isRtl = this.elStyles.direction === "rtl";
      const contentElOffsetWidth = this.contentEl.offsetWidth;
      const isHeightAuto = this.heightAutoObserverEl.offsetHeight <= 1;
      const isWidthAuto = this.heightAutoObserverEl.offsetWidth <= 1 || contentElOffsetWidth > 0;
      const contentWrapperElOffsetWidth = this.contentWrapperEl.offsetWidth;
      const elOverflowX = this.elStyles.overflowX;
      const elOverflowY = this.elStyles.overflowY;
      this.contentEl.style.padding = `${this.elStyles.paddingTop} ${this.elStyles.paddingRight} ${this.elStyles.paddingBottom} ${this.elStyles.paddingLeft}`;
      this.wrapperEl.style.margin = `-${this.elStyles.paddingTop} -${this.elStyles.paddingRight} -${this.elStyles.paddingBottom} -${this.elStyles.paddingLeft}`;
      const contentElScrollHeight = this.contentEl.scrollHeight;
      const contentElScrollWidth = this.contentEl.scrollWidth;
      this.contentWrapperEl.style.height = isHeightAuto ? "auto" : "100%";
      this.placeholderEl.style.width = isWidthAuto ? `${contentElOffsetWidth || contentElScrollWidth}px` : "auto";
      this.placeholderEl.style.height = `${contentElScrollHeight}px`;
      const contentWrapperElOffsetHeight = this.contentWrapperEl.offsetHeight;
      this.axis.x.isOverflowing = contentElOffsetWidth !== 0 && contentElScrollWidth > contentElOffsetWidth;
      this.axis.y.isOverflowing = contentElScrollHeight > contentWrapperElOffsetHeight;
      this.axis.x.isOverflowing = elOverflowX === "hidden" ? false : this.axis.x.isOverflowing;
      this.axis.y.isOverflowing = elOverflowY === "hidden" ? false : this.axis.y.isOverflowing;
      this.axis.x.forceVisible = this.options.forceVisible === "x" || this.options.forceVisible === true;
      this.axis.y.forceVisible = this.options.forceVisible === "y" || this.options.forceVisible === true;
      this.hideNativeScrollbar();
      const offsetForXScrollbar = this.axis.x.isOverflowing ? this.scrollbarWidth : 0;
      const offsetForYScrollbar = this.axis.y.isOverflowing ? this.scrollbarWidth : 0;
      this.axis.x.isOverflowing = this.axis.x.isOverflowing && contentElScrollWidth > contentWrapperElOffsetWidth - offsetForYScrollbar;
      this.axis.y.isOverflowing = this.axis.y.isOverflowing && contentElScrollHeight > contentWrapperElOffsetHeight - offsetForXScrollbar;
      this.axis.x.scrollbar.size = this.getScrollbarSize("x");
      this.axis.y.scrollbar.size = this.getScrollbarSize("y");
      if (this.axis.x.scrollbar.el)
        this.axis.x.scrollbar.el.style.width = `${this.axis.x.scrollbar.size}px`;
      if (this.axis.y.scrollbar.el)
        this.axis.y.scrollbar.el.style.height = `${this.axis.y.scrollbar.size}px`;
      this.positionScrollbar("x");
      this.positionScrollbar("y");
      this.toggleTrackVisibility("x");
      this.toggleTrackVisibility("y");
      if (this.vwvLayoutPass < 2 && this.contentWrapperEl && (vwvBeforeWidth !== this.contentWrapperEl.offsetWidth || vwvBeforeHeight !== this.contentWrapperEl.offsetHeight)) {
        this.vwvLayoutPass += 1;
        this.recalculate();
        this.vwvLayoutPass -= 1;
      }
    }
    /**
     * Calculate scrollbar size
     */
    getScrollbarSize(axis = "y") {
      var _a, _b;
      if (!this.axis[axis].isOverflowing || !this.contentEl) {
        return 0;
      }
      const contentSize = this.contentEl[this.axis[axis].scrollSizeAttr];
      const trackSize = (_b = (_a = this.axis[axis].track.el) == null ? void 0 : _a[this.axis[axis].offsetSizeAttr]) != null ? _b : 0;
      const scrollbarRatio = trackSize / contentSize;
      let scrollbarSize;
      scrollbarSize = Math.max(
        ~~(scrollbarRatio * trackSize),
        this.options.scrollbarMinSize
      );
      if (this.options.scrollbarMaxSize) {
        scrollbarSize = Math.min(scrollbarSize, this.options.scrollbarMaxSize);
      }
      return scrollbarSize;
    }
    positionScrollbar(axis = "y") {
      var _a, _b, _c;
      const scrollbar = this.axis[axis].scrollbar;
      if (!this.axis[axis].isOverflowing || !this.contentWrapperEl || !scrollbar.el || !this.elStyles) {
        return;
      }
      const contentSize = this.contentWrapperEl[this.axis[axis].scrollSizeAttr];
      const trackSize = ((_a = this.axis[axis].track.el) == null ? void 0 : _a[this.axis[axis].offsetSizeAttr]) || 0;
      const hostSize = parseInt(this.elStyles[this.axis[axis].sizeAttr], 10);
      let scrollOffset = this.contentWrapperEl[this.axis[axis].scrollOffsetAttr];
      scrollOffset = axis === "x" && this.isRtl && ((_b = _SimpleBarCore.getRtlHelpers()) == null ? void 0 : _b.isScrollOriginAtZero) ? -scrollOffset : scrollOffset;
      if (axis === "x" && this.isRtl) {
        scrollOffset = ((_c = _SimpleBarCore.getRtlHelpers()) == null ? void 0 : _c.isScrollingToNegative) ? scrollOffset : -scrollOffset;
      }
      const scrollPourcent = scrollOffset / (contentSize - hostSize);
      let handleOffset = ~~((trackSize - scrollbar.size) * scrollPourcent);
      handleOffset = axis === "x" && this.isRtl ? -handleOffset + (trackSize - scrollbar.size) : handleOffset;
      scrollbar.el.style.transform = axis === "x" ? `translate3d(${handleOffset}px, 0, 0)` : `translate3d(0, ${handleOffset}px, 0)`;
    }
    toggleTrackVisibility(axis = "y") {
      const track = this.axis[axis].track.el;
      const scrollbar = this.axis[axis].scrollbar.el;
      if (!track || !scrollbar || !this.contentWrapperEl) return;
      if (this.axis[axis].isOverflowing || this.axis[axis].forceVisible) {
        track.style.visibility = "visible";
        this.contentWrapperEl.style[this.axis[axis].overflowAttr] = "scroll";
        this.el.classList.add(`${this.classNames.scrollable}-${axis}`);
      } else {
        track.style.visibility = "hidden";
        this.contentWrapperEl.style[this.axis[axis].overflowAttr] = "hidden";
        this.el.classList.remove(`${this.classNames.scrollable}-${axis}`);
      }
      if (this.axis[axis].isOverflowing) {
        scrollbar.style.display = "block";
      } else {
        scrollbar.style.display = "none";
      }
    }
    showScrollbar(axis = "y") {
      if (this.axis[axis].isOverflowing && !this.axis[axis].scrollbar.isVisible) {
        addClasses2(this.axis[axis].scrollbar.el, this.classNames.visible);
        this.axis[axis].scrollbar.isVisible = true;
      }
    }
    hideScrollbar(axis = "y") {
      if (this.isDragging) return;
      if (this.axis[axis].isOverflowing && this.axis[axis].scrollbar.isVisible) {
        removeClasses2(this.axis[axis].scrollbar.el, this.classNames.visible);
        this.axis[axis].scrollbar.isVisible = false;
      }
    }
    hideNativeScrollbar() {
      if (!this.offsetEl) return;
      this.offsetEl.style[this.isRtl ? "left" : "right"] = this.axis.y.isOverflowing || this.axis.y.forceVisible ? `-${this.scrollbarWidth}px` : "0px";
      this.offsetEl.style.bottom = this.axis.x.isOverflowing || this.axis.x.forceVisible ? `-${this.scrollbarWidth}px` : "0px";
    }
    onMouseMoveForAxis(axis = "y") {
      const currentAxis = this.axis[axis];
      if (!currentAxis.track.el || !currentAxis.scrollbar.el) return;
      currentAxis.track.rect = currentAxis.track.el.getBoundingClientRect();
      currentAxis.scrollbar.rect = currentAxis.scrollbar.el.getBoundingClientRect();
      if (this.isWithinBounds(currentAxis.track.rect)) {
        this.showScrollbar(axis);
        addClasses2(currentAxis.track.el, this.classNames.hover);
        if (this.isWithinBounds(currentAxis.scrollbar.rect)) {
          addClasses2(currentAxis.scrollbar.el, this.classNames.hover);
        } else {
          removeClasses2(currentAxis.scrollbar.el, this.classNames.hover);
        }
      } else {
        removeClasses2(currentAxis.track.el, this.classNames.hover);
        if (this.options.autoHide) {
          this.hideScrollbar(axis);
        }
      }
    }
    onMouseLeaveForAxis(axis = "y") {
      removeClasses2(this.axis[axis].track.el, this.classNames.hover);
      removeClasses2(this.axis[axis].scrollbar.el, this.classNames.hover);
      if (this.options.autoHide) {
        this.hideScrollbar(axis);
      }
    }
    /**
     * on scrollbar handle drag movement starts
     */
    onDragStart(e, axis = "y") {
      var _a;
      this.isDragging = true;
      const elDocument = getElementDocument2(this.el);
      const elWindow = getElementWindow2(this.el);
      const scrollbar = this.axis[axis].scrollbar;
      const eventOffset = axis === "y" ? e.pageY : e.pageX;
      this.axis[axis].dragOffset = eventOffset - (((_a = scrollbar.rect) == null ? void 0 : _a[this.axis[axis].offsetAttr]) || 0);
      this.draggedAxis = axis;
      addClasses2(this.el, this.classNames.dragging);
      elDocument.addEventListener("mousemove", this.drag, true);
      elDocument.addEventListener("mouseup", this.onEndDrag, true);
      if (this.removePreventClickId === null) {
        elDocument.addEventListener("click", this.preventClick, true);
        elDocument.addEventListener("dblclick", this.preventClick, true);
      } else {
        elWindow.clearTimeout(this.removePreventClickId);
        this.removePreventClickId = null;
      }
    }
    onTrackClick(e, axis = "y") {
      var _a, _b, _c, _d;
      const currentAxis = this.axis[axis];
      if (!this.options.clickOnTrack || !currentAxis.scrollbar.el || !this.contentWrapperEl)
        return;
      e.preventDefault();
      const elWindow = getElementWindow2(this.el);
      this.axis[axis].scrollbar.rect = currentAxis.scrollbar.el.getBoundingClientRect();
      const scrollbar = this.axis[axis].scrollbar;
      const scrollbarOffset = (_b = (_a = scrollbar.rect) == null ? void 0 : _a[this.axis[axis].offsetAttr]) != null ? _b : 0;
      const hostSize = parseInt(
        (_d = (_c = this.elStyles) == null ? void 0 : _c[this.axis[axis].sizeAttr]) != null ? _d : "0px",
        10
      );
      let scrolled = this.contentWrapperEl[this.axis[axis].scrollOffsetAttr];
      const t = axis === "y" ? this.mouseY - scrollbarOffset : this.mouseX - scrollbarOffset;
      const dir = t < 0 ? -1 : 1;
      const scrollSize = dir === -1 ? scrolled - hostSize : scrolled + hostSize;
      const speed = 40;
      const scrollTo = () => {
        if (!this.contentWrapperEl) return;
        if (dir === -1) {
          if (scrolled > scrollSize) {
            scrolled -= speed;
            this.contentWrapperEl[this.axis[axis].scrollOffsetAttr] = scrolled;
            elWindow.requestAnimationFrame(scrollTo);
          }
        } else {
          if (scrolled < scrollSize) {
            scrolled += speed;
            this.contentWrapperEl[this.axis[axis].scrollOffsetAttr] = scrolled;
            elWindow.requestAnimationFrame(scrollTo);
          }
        }
      };
      scrollTo();
    }
    /**
     * Getter for content element
     */
    getContentElement() {
      return this.contentEl;
    }
    /**
     * Getter for original scrolling element
     */
    getScrollElement() {
      return this.contentWrapperEl;
    }
    removeListeners() {
      const elWindow = getElementWindow2(this.el);
      const elDocument = getElementDocument2(this.el);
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
    }
    /**
     * Remove all listeners from DOM nodes
     */
    unMount() {
      this.removeListeners();
    }
    /**
     * Check if mouse is within bounds
     */
    isWithinBounds(bbox) {
      return this.mouseX >= bbox.left && this.mouseX <= bbox.left + bbox.width && this.mouseY >= bbox.top && this.mouseY <= bbox.top + bbox.height;
    }
    /**
     * Find element children matches query
     */
    findChild(el, query) {
      const matches = el.matches || el.webkitMatchesSelector || el.mozMatchesSelector || el.msMatchesSelector;
      return Array.prototype.filter.call(
        el.children,
        (child) => matches.call(child, query)
      )[0];
    }
  };
  __publicField(_SimpleBarCore, "rtlHelpers", null);
  __publicField(_SimpleBarCore, "defaultOptions", {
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
  __publicField(_SimpleBarCore, "getOptions", getOptions2);
  __publicField(_SimpleBarCore, "helpers", helpers_exports);
  var SimpleBarCore = _SimpleBarCore;

  // wrapper.ts
  var { getOptions: getOptions3, addClasses: addClasses3 } = SimpleBarCore.helpers;
  var _SimpleBar = class _SimpleBar extends SimpleBarCore {
    constructor(...args) {
      super(...args);
      _SimpleBar.instances.set(args[0], this);
    }
    static initDOMLoadedElements() {
      document.removeEventListener(
        "DOMContentLoaded",
        this.initDOMLoadedElements
      );
      window.removeEventListener("load", this.initDOMLoadedElements);
      Array.prototype.forEach.call(
        document.querySelectorAll("[data-simplebar]"),
        (el) => {
          if (el.getAttribute("data-simplebar") !== "init" && !_SimpleBar.instances.has(el))
            new _SimpleBar(el, getOptions3(el.attributes));
        }
      );
    }
    static removeObserver() {
      if (_SimpleBar.globalObserver) {
        _SimpleBar.globalObserver.disconnect();
      }
    }
    initDOM() {
      if (!Array.prototype.filter.call(
        this.el.children,
        (child) => child.classList.contains(this.classNames.wrapper)
      ).length) {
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
        addClasses3(
          this.heightAutoObserverWrapperEl,
          this.classNames.heightAutoObserverWrapperEl
        );
        addClasses3(
          this.heightAutoObserverEl,
          this.classNames.heightAutoObserverEl
        );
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
          this.contentWrapperEl.setAttribute(
            "tabindex",
            this.options.tabIndex.toString()
          );
        }
        if (this.contentWrapperEl) {
          this.contentWrapperEl.setAttribute("role", "region");
        }
        if (this.contentWrapperEl) {
          this.contentWrapperEl.setAttribute("aria-label", this.options.ariaLabel);
        }
      }
      if (!this.axis.x.track.el || !this.axis.y.track.el) {
        const track = document.createElement("div");
        const scrollbar = document.createElement("div");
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
    }
    unMount() {
      SimpleBarCore.prototype.unMount.call(this);
      _SimpleBar.instances.delete(this.el);
    }
    static initHtmlApi() {
      this.initDOMLoadedElements = this.initDOMLoadedElements.bind(this);
      if (typeof MutationObserver !== "undefined") {
        this.globalObserver = new MutationObserver(_SimpleBar.handleMutations);
        this.globalObserver.observe(document, { childList: true, subtree: true });
      }
      if (document.readyState === "complete" || // @ts-ignore: IE specific
      document.readyState !== "loading" && !document.documentElement.doScroll) {
        window.setTimeout(this.initDOMLoadedElements);
      } else {
        document.addEventListener("DOMContentLoaded", this.initDOMLoadedElements);
        window.addEventListener("load", this.initDOMLoadedElements);
      }
    }
    static handleMutations(mutations) {
      mutations.forEach((mutation) => {
        mutation.addedNodes.forEach((addedNode) => {
          if (addedNode.nodeType === 1) {
            if (addedNode.hasAttribute("data-simplebar")) {
              if (!_SimpleBar.instances.has(addedNode) && document.documentElement.contains(addedNode)) {
                new _SimpleBar(
                  addedNode,
                  getOptions3(addedNode.attributes)
                );
              }
            } else {
              addedNode.querySelectorAll("[data-simplebar]").forEach((el) => {
                if (el.getAttribute("data-simplebar") !== "init" && !_SimpleBar.instances.has(el) && document.documentElement.contains(el))
                  new _SimpleBar(el, getOptions3(el.attributes));
              });
            }
          }
        });
        mutation.removedNodes.forEach((removedNode) => {
          if (removedNode.nodeType === 1) {
            if (removedNode.getAttribute("data-simplebar") === "init") {
              const instance = _SimpleBar.instances.get(removedNode);
              if (!document.documentElement.contains(removedNode) && instance) {
                instance.unMount();
              }
            } else {
              Array.prototype.forEach.call(
                removedNode.querySelectorAll(
                  '[data-simplebar="init"]'
                ),
                (el) => {
                  const instance = _SimpleBar.instances.get(el);
                  if (!document.documentElement.contains(el) && instance) {
                    instance.unMount();
                  }
                }
              );
            }
          }
        });
      });
    }
  };
  __publicField(_SimpleBar, "globalObserver");
  __publicField(_SimpleBar, "instances", /* @__PURE__ */ new WeakMap());
  var SimpleBar = _SimpleBar;

  // entry.ts
  window.VWVSimpleBar = SimpleBar;
})();
}());
