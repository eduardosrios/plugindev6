VaultWeave customer guide

Open index.html in a current browser. Keep the assets folder beside it.
The chapters, search, font and illustrations work directly from disk without a web server or an Internet connection. External references and product services require their own connection and setup.

The local scrolling dependencies include SimpleBar and a maintained Lodash 4.18.1 debounce/throttle subset. This is not the full Lodash library. The complete Lodash license is in assets/vendor/lodash-LICENSE.txt.

The SimpleBar BUILD.txt records the plugin's WordPress preview-host setup, where WordPress provides Lodash. This standalone guide instead loads the local subset, then lodash-bridge.js supplies it to SimpleBar and restores any earlier window._ through noConflict. The SimpleBar JavaScript and CSS themselves are unchanged.
