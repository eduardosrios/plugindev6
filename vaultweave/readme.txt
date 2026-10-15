=== VaultWeave ===
Contributors: eduardosrios
Tags: private files, protected downloads, access control
Requires at least: 7.1
Tested up to: 7.1
Requires PHP: 8.3
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Protect private files and deliver controlled downloads with accountable access rules.

== Description ==

VaultWeave is currently under development. Its protected storage and controlled delivery services preserve recoverable originals and evaluate current access rules before admitting downloads.

The current development build includes private grant issuance, revocation, bounded streaming and scoped policy services. Customer interfaces and the remaining selected workflows are being integrated and verified.

This development snapshot is not a completed distribution. External service connections require the respective account, permissions and configuration.

== Installation ==

1. Install the plugin in a standard WordPress installation running PHP 8.3.
2. Activate VaultWeave. Activation preserves existing files and data.
3. Complete the relevant storage and access configuration before protecting production files.

== Frequently Asked Questions ==

= Does deactivation expose protected files? =

Deactivation retains private files, access data and server protection. It does not restore public originals automatically.

= Does a private bearer link identify its recipient? =

A bearer link permits access through possession of its secret. Recipient-bound links additionally require the selected account.

== Changelog ==

= 1.0.0 =

Initial version under development. Final release notes will describe the verified distribution.

== Credits ==

The provisional shield icon is by Nur syifa fauziah from Flaticon. Attribution and the source link are included in assets/images/credits.txt.
