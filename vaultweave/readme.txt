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

= How do I use an ACF Text form to grant file access? =

Activate Advanced Custom Fields. On the post that will host the form, add a Text field and copy its field key. In VaultWeave > Integrations > Forms and protected uploads, enable the Advanced Custom Fields connection and select Save connection. In Form provider, select Advanced Custom Fields, enter the ACF post ID and choose Open mapping.

Enable the mapping, enter the Text field key in Native context field and choose a Configured file access scope. For each configured target, enter its protected file ID and native-form requirement ID in the format file ID|required ID. Leave Native upload fields empty for a Text-only workflow. Choose Save native mapping.

Place `[vaultweave_form adapter="acf" form="POST_ID" id="FILE_ID"]` on the page where the intended account will start, using the actual post and requested file IDs. Test the submission with an account that can edit the ACF post and meets the file’s other access rules. If the page shows that the connection is unavailable, review the provider and the saved mapping.

= How do I protect uploads inside an ACF Repeater? =

Install and activate ACF Pro with its Repeater field available. In VaultWeave > Integrations > Forms and protected uploads, enable the Advanced Custom Fields connection and open the mapping for the existing ACF post. In Native upload fields, enter the Repeater and nested File or Image field keys joined by a dot, such as `field_documents.field_file`. Save the mapping, then submit an upload on the actual ACF form. Verify that VaultWeave publishes the intended attachment and that the authorized account can download it. Verify that an unrelated account is denied. Review this workflow on your site after setup.

= What happens to files in mapped native upload fields? =

Choose fields dedicated to VaultWeave. When VaultWeave protects a submitted file from a mapped field, it moves the file into private storage and links to the original stop working. Use controlled VaultWeave links for delivery. Remove original upload links from the form provider's notifications and confirmations.

= How do I move VaultWeave settings to another site? =

Open VaultWeave > Export/Import and choose Download settings. VaultWeave saves `vaultweave-settings.json`. It uses the `vaultweave-settings` format and schema version `1`. The `settings` object contains the portable values. Credentials, private link secrets, and protected file contents stay on their original site.

On the destination site, choose a JSON file up to 1 MiB and select Validate and preview to check it without changing settings. Choose Merge to keep values omitted from the file. Choose Replace portable settings to reset omitted portable values to their defaults. Both modes preserve destination credentials and separate workflow settings. After preview, select the file again and choose Import settings.

= How do I move protected file metadata? =

In VaultWeave > Export/Import, choose JSON, XML or CSV, enter the protected file IDs, and choose Download file metadata. Store the document privately. It contains metadata and content digests. Protected file contents, credentials and password secrets require separate handling.

On the destination, place the matching source files inside the approved source directory and use paths relative to that directory in the import document. Use Download sample format for the selected format. In that directory's import section, choose the format and a File metadata document up to 4 MiB, then select Validate and prepare import. Review the prepared rows, then choose Resume up to 10 import rows. Resolve any rows that need review and verify the intended access rules before sharing imported files. Imported password requirements stay locked until you configure them on the destination.

= How do I run a prepared import in the background? =

After Validate and prepare import, open VaultWeave > Files and find the batch under Import progress for the same approved source. Review its row counts, then choose Queue current batch. Open VaultWeave > Tools > Scheduled jobs to check the worker result. WordPress background jobs must run for queued work to finish. Queueing a prepared batch starts that import without waiting for the Hourly or Daily folder-pull interval.

Return to Import progress to check the individual rows. A job failure and a pending row can occur together when the worker stops before importing that row. Keep the original files and inspect the job result before retrying. Rows marked for review or interrupted recovery need their displayed action and current server checks before work can continue.

= How does my host enable folder imports and source protection? =

Ask your hosting administrator to configure the Source deployment before enabling a directory. A standard activation cannot verify this deployment by itself. The setup applies to the PHP processes that serve WordPress and run its scheduled jobs.

The hosting administrator uses the `vwv_source_server_setup` action in server-managed WordPress code to register a callable with `VWV_Source_Native::vwv_set_readiness()`. The callable must establish that earlier executors without the current boundary have stopped, that independent workers in the target PHP runtime honor nonblocking file exclusion, and that the evidence still applies to the current deployment. After verifying those conditions, it returns the current deployment generation as a 64-character lowercase SHA-256 string. If verification fails, VaultWeave keeps Source operations unavailable. Folder choices saved in WordPress cannot establish server readiness.

After setup, open a fresh VaultWeave admin page and check that the Source boundary warning has cleared. In Files, open Sources and file transfer. Start with a disposable file in an approved directory and verify delivery through its controlled link. Scheduled pulls also require working WordPress background jobs. Recheck the server setup after changes to PHP, storage, or how WordPress jobs run.

= How do I schedule folder imports? =

In VaultWeave > Files, open Sources and file transfer and choose an approved directory. The server must be able to verify the file source, and WordPress background jobs must be able to run. Select Enable this approved source and Request scheduled additive folder pulls. Set Pull interval to Hourly or Daily, then choose Save source choices.

Choose Schedule next folder pull. Open VaultWeave > Tools > Scheduled jobs to check the saved job. The worker must finish the pull before it can schedule the next run. Folder pulls add new files. Changed paths in earlier imports require review.

The first scheduled pull waits for the selected interval. Enabling scheduled pulls and saving source choices prepares the source settings. Schedule next folder pull creates the job. If an earlier pull needs review, inspect that job and its import progress before scheduling again.

= Does deactivation expose protected files? =

Deactivation retains private files, access data and server protection. It does not restore public originals automatically.

= Does a private bearer link identify its recipient? =

A bearer link permits access through possession of its secret. Recipient-bound links additionally require the selected account.

Open VaultWeave > Private links and enter one IPv4 or IPv6 address in Allowed IP address when creating a recipient or bearer link. To change or remove the restriction, open Edit link limits. Enter the new address or clear the field, then select Save link limits.

VaultWeave compares the entry with the connecting address reported by your web server. Check access from the intended network before sharing the link. The recipient account requirement, expiry and download limit still apply when configured.

= How do I verify PayPal paid-file access? =

Open VaultWeave > Integrations > Purchase and payment access. Use an HTTPS site and start in Sandbox. In PayPal, set up the merchant account, API application and webhook for this site. In VaultWeave, choose the matching environment and save the merchant ID, webhook ID and application credentials. Enable PayPal paid-file access and configure an offer for one protected file.

Use a separate buyer account to complete the checkout on its published page. Confirm the buyer gets the intended file after payment. Refund the payment and confirm the buyer loses the remaining download access. Verify the intended PayPal webhook is delivered to the site. Run these checks in the selected environment before using it for customer payments.

Local testing verified checkout, delivery and refund with a simulated PayPal service. Live PayPal connectivity and webhook delivery still require verification using your merchant setup.

= How do I verify membership or course access? =

Install and activate the provider plugin, then enable its connection in VaultWeave > Integrations. In the protected file editor, use Membership and course access to select the connection and enter its native resource ID. The membership or course requirement applies alongside the file’s existing access rules.

Use a disposable protected file and a separate reader account. Confirm the reader receives the expected file while their access is active. End that access in the provider and repeat the download with the same reader and the same file rule. Confirm that the reader is denied. If the provider plugin is missing, the WordPress Dashboard and VaultWeave > Integrations show which plugin to install or activate.

WooCommerce Memberships, WooCommerce Subscriptions, MemberPress and LearnDash require an authorized installation and manual verification before production use:

* WooCommerce Memberships: Grant a test membership plan to the reader, then expire the membership.
* WooCommerce Subscriptions: Assign an active subscription for a test product. Repeat after the subscription ends. If your rules depend on payment or renewal, also check a paid renewal and a native refund.
* MemberPress: Complete a manual membership transaction with a finite access term. Repeat once the membership expires or is deactivated.
* LearnDash: Enroll the reader in the selected course, then remove or expire the enrollment.

= What activity data does VaultWeave keep? =

Open VaultWeave > Advanced and select Privacy. Activity logging records download outcomes. Choose None, Anonymized or Full for the address stored with new events. Anonymized is the default. Turning logging Off stops new activity records.

The retention setting controls scheduled cleanup of activity events and temporary parts from unfinished uploads. Zero turns off automatic cleanup. Use WordPress Tools > Export Personal Data or Erase Personal Data for subject requests about activity and saved collections. Erasure removes the subject’s identifiers from activity. The remaining event can be kept for audit and download totals until cleanup.

= How do I configure and verify Cloudflare cache protection? =

Open VaultWeave > Integrations > Cloudflare cache bypass on the canonical HTTPS address of your proxied site. Enter the active zone ID and a token scoped to reading that zone and managing its cache rules. Include purge permission if you plan to purge selected URLs. Select Enable provider connection and use Save connection. Saving leaves existing rules in place.

Under Cloudflare rule actions, use Inspect zone and rule, then Apply or update owned bypass. Inspect again and check the owned rule against your protected routes. Verify that unrelated rules and their order are unchanged.

Use a disposable protected file. Confirm an entitled reader gets the expected bytes using its canonical file-only URL through Cloudflare. Revoke that reader’s access and check the same URL in a separate signed-out session. Confirm denial and check the protected response’s cache status. Verify that an unrelated public URL still follows its existing rule.

To test Purge selected canonical file URLs, select the disposable file on a canonical HTTPS site without an explicit port. Check the acknowledgement for that URL and verify edge behavior separately. To withdraw the test rule, use Remove owned bypass while still enabled and inspect again. Switching Off leaves existing Cloudflare rules in place.

Local checks used simulated Cloudflare responses. Verify real rule propagation, purge acknowledgement and cache behavior on your configured zone.

= How do I review an AI suggestion before applying it? =

Open VaultWeave > Integrations > AI assistance and private discovery. Follow Manage credentials in WordPress Connectors to connect an authorized provider. Back in Integrations, enable Reviewed drafts for that provider, choose a supported model and use Save AI settings.

In Files, open an indexed file you are authorized to manage. In Reviewed suggestions, choose the provider and a target such as Document summary field. Enter an instruction and select Generate suggestion to review. Preview leaves the file’s saved values unchanged.

Check the exact suggestion and target, select I reviewed this exact suggestion and its target, then select Apply reviewed suggestion. Reopen the file to verify the selected field. Generation may send authorized excerpts and your instruction to the provider.

Local checks covered the setup warning and simulated provider responses for review and apply. Verify the complete workflow with your connected provider before use.

= How do I set up private semantic search and cited answers? =

In VaultWeave > Integrations > AI assistance and private discovery, connect OpenAI through WordPress Connectors. Under OpenAI, enable private semantic discovery, set the supported embedding model and dimensions, then select Save AI settings. For cited answers, enable cited answers under a connected OpenAI or Anthropic account and choose its text model.

Open an indexed file you can manage. In Semantic index, select Build next semantic index step until the status is ready. Add [vaultweave_semantic_library] to the intended WordPress page. Sign in and use Find related passages to check search, or choose your enabled answer provider and select Ask with citations. You can name and save a collection, then open My saved collections to rerun it against current access.

Check the returned passages and citations against the intended files. Verify with another account whose accessible files differ. If there is insufficient eligible source material, the library may return an insufficient-evidence result. Requests can send questions and authorized excerpts to the selected provider. Vectors are stored on your site. Masking is best effort.

Local WordPress checks covered sign-in, private collections and behavior with embeddings Off. Verify indexed search and cited answers with your connected providers before using them with private content.

= How do I verify a remote storage connection? =

In VaultWeave > Integrations, open the provider card. For Amazon S3, Cloudflare R2, Wasabi or DigitalOcean Spaces, use a private bucket or space. Enter the region and endpoint as applicable, scope the connection to the intended prefix, and supply credentials with permission for the operations you will use.

For Dropbox, Google Drive, Microsoft OneDrive or Box, register the matching WordPress callback with your authorized application. Save the application, select Connect saved application and authorize the intended account. Choose the intended drive or folder where applicable. Box supports reading and attaching files.

In Remote files, use Browse files to confirm the connection shows the intended source. Import a small test file, then confirm that the protected file opens for an eligible account under its WordPress access rules. For supported connections, separately verify uploads or mirrors and the configured changes or notifications workflow. Local files are retained.

= How do I verify CloudFront delivery and refresh? =

In the CloudFront connection, select the existing private storage origin. Use a distribution bound to that origin and a trusted public key matching the authorized signer. Verify that VaultWeave has an acknowledged mirrored copy for the selected file. From an allowed account, check the chosen file and version. In Remote files, use Request cache refresh for the acknowledged copy and verify the actual distribution reports the expected result.

Previously issued CloudFront links can be reused by their holder until they expire. Use controlled delivery for files that need continuing restrictions, download accounting or immediate revocation.

= How do I verify a GitHub Release connection? =

Select the intended repository and one release tag or release ID. Choose public access explicitly for a public release. For a private release, supply an authorized token with read access to the repository contents. Browse the configured release and verify the selected asset.

Before attaching the asset, make sure VaultWeave’s private storage is ready and WordPress scheduled jobs can run. Attaching queues a job to copy the asset into private storage. In VaultWeave > Tools, check Scheduled jobs for the transfer result. Open the resulting file in VaultWeave and verify that an authorized reader can download the expected asset. Check access again in a separate signed-out session for a file restricted to that reader.

To use release notifications, configure the matching webhook secret and your site’s REST route for vaultweave/v1/remote/github. Check that an update changes only the intended mapped file and that the updated file still follows its access rules.

Configured credentials alone do not establish live access. The real account, transfer, distribution and webhook checks depend on your provider setup.

= How do I verify audience consent and delivery? =

In VaultWeave > Integrations > Audience and social connections, save and connect the intended service. Where the provider offers Test current connection, use it to verify the account read. Confirm that the application has permission for the selected lists and tags. MailerLite uses Export consented MailerLite CSV and needs no API connection.

Open the relevant file in VaultWeave. In Audience consent, select the provider and permitted List IDs or Tag IDs, enter the consent statement, then select Save audience consent. Open the published file page as an eligible reader. Start the secure consent session, verify the email and give consent. Complete the separate confirmation when enabled.

Verify that only the intended confirmed contact reaches the selected list or appears in the CSV. Withdraw consent as the same reader and verify the resulting transfer status in WordPress and with the actual provider. Local WordPress testing covered email verification, consent and withdrawal. Confirm the actual provider’s account, list and delivery behavior before relying on synchronization.

= How do I verify social sign-in and linked accounts? =

In Audience and social connections, choose Facebook, X or LinkedIn. Register the exact callback displayed for that provider, save the application credentials and select Enable this connection for each provider you intend to offer. Test with a dedicated provider account. For an existing WordPress account, open Connected social accounts in the WordPress profile and link the intended identity.

Use a separate browser session to verify that the provider signs in to the expected WordPress account and that only entitled files open. To display Create account for an enabled provider, select Anyone can register under WordPress Settings > General. For reader accounts, choose Subscriber as the New User Default Role. Verify that the intended provider and email complete the local account flow. Check the Unlink account action where available. Saved settings alone do not verify the live application, permissions or callback.

= How do I verify an outgoing webhook? =

In VaultWeave > Integrations > Operator access and webhooks, select Slack, Zapier or Make. Enter the receiving HTTPS endpoint and signing secret. Select the intended events, permitted file IDs and authorized manager, then enable the connection and save webhook settings.

Enable Explicit test notifications and select Queue one test notification for a permitted file. Confirm arrival at the intended receiver. Configure a Zapier or Make workflow to verify the raw-body HMAC, timestamp and delivery ID before carrying out its actions. Slack incoming webhooks do not verify the custom signature. A response from Slack confirms delivery to the endpoint only.

With Download events enabled, VaultWeave queues a notification after a completed protected download when event logging and the site’s consent settings permit collecting that event. The payload contains the number of bytes delivered. Verified lead events require a current verified consent. The payload contains confirmation status and excludes contact details. Each ordinary event gets at most one delivery attempt per configured receiver. Check receiver history for the delivery ID after an uncertain result.

Check one normal selected event and the corresponding outcome at the receiver. Disable the connection and verify that further matching events send nothing. Actual account and receiving workflow verification requires your configured destination.

= How do I require two-factor verification on a file or package? =

In VaultWeave > Files, open the protected file or package. Under Two-factor verification, create a verification requirement with a unique ID, a method and a trusted session duration. Save the requirement, then enter its ID under Verification requirement in Access rules and select Save access rules. Creating the requirement alone does not attach it.

With Email, the signed-in reader requests a verification code for the current account. Choose Authenticator for app-based verification. The reader can select Set up authenticator and securely store the one-time recovery codes shown during enrollment. Verify access from a fresh session to confirm it still requires the chosen proof. Clear the item’s own requirement in Access rules to remove it. Inherited rules still apply.

= How do I download a private file with REST? =

In VaultWeave > Integrations > Operator access and webhooks, enable Scoped REST keys and Read operations. Under Your scoped keys, create a key for the download operation and the intended protected file ID. The key uses the current account’s file permissions.

Use your WordPress REST base to send an HTTPS POST to `vaultweave/v1/operator/download`. Send the key in the `Authorization: Bearer` header and use `Content-Type: application/json`. For file ID 456, the JSON body is `{"files":[456]}`. A successful response is the complete private file attachment. Store it privately.

For a ZIP of several authorized files, create a key scoped to zip and the intended file IDs. Send the request to `vaultweave/v1/operator/zip` using the same HTTPS and JSON headers. A body such as `{"files":[456,789]}` returns one ZIP attachment with those files in request order.

Revoke keys you no longer use under Your scoped keys.

= How do I export a private file manifest or index a document with WP-CLI? =

In VaultWeave > Integrations > Operator access and webhooks, enable Authenticated operator CLI. Enable Read operations for export or Write operations for indexing. Use a WordPress account with permission for the intended protected file.

Run `wp vaultweave operator export --user=<account> --input=<json>` and supply a JSON object such as `{"files":[456],"format":"json"}`. Use the intended account and file ID. The command prints a private JSON manifest with file metadata and digests. Keep the manifest in private storage.

Run `wp vaultweave operator index --user=<account> --input=<json>` with a JSON object such as `{"files":[456]}` to index a supported protected document. On success, the response includes the file ID and `"indexed":true`. Turn off the operator channels you no longer need.

= How do I email a scoped private link to a WordPress recipient? =

Enable the relevant local operator channel and Email in VaultWeave > Integrations > Operator access and webhooks. Use an operator account with permission for the protected file. For WP-CLI, use the email operation with --user and --input. Supply one file ID in files, one current WordPress account ID in recipient, and any link limits under constraints. Use a unique request_id if an automation needs to correlate or retry the action.

The link requires the named recipient to sign in. A successful response means WordPress accepted the mail attempt. Verify inbox delivery through your configured WordPress mail transport. If an outcome is uncertain, check the existing audit record before starting a new request.

= How do I generate and manage file passwords? =

Open the protected file in VaultWeave > Files. In Access rules under Add an independent password, select Generate password, then select Show password if you need to copy it before saving. Set New password expiry (UTC) and New password uses as needed. Zero uses means unlimited. Select Save access rules. Repeat to create a separate password with its own limits.

Leaving the new password blank preserves saved passwords. Saved values are stored as hashes. Use Rotate password to replace the selected password while retaining its expiry and limit. Use Reset selected count to reset the intended usage counter. Existing activity history remains available.

== External Services ==

VaultWeave offers two optional bot verification services. In VaultWeave > Integrations > Bot gates and cache protection, save the provider connection, then select it for the operation you want to protect. VaultWeave loads the selected provider's widget when the operation requires verification. Set the operation to Off to stop its widget and verification requests.

Bot verification supports native WordPress login and registration, owner frontend upload, selected WordPress pages, and selected protected downloads. In Download, choose Selected files and packages to require verification for the items you select, or choose All protected downloads. Check the runtime status in settings and verify the configured provider on your site. File access still depends on the site's normal access rules.

= Cloudflare Turnstile =

When Turnstile is selected, the visitor's browser loads the widget from challenges.cloudflare.com. VaultWeave supplies the public site key, an action label and an opaque challenge identifier (cData). Cloudflare processes client-side signals such as the visitor's IP address, browser user agent, TLS fingerprint and the site key's associated origin.

The browser returns the widget response token to WordPress. WordPress sends that token and the configured private Turnstile secret to Cloudflare Siteverify at challenges.cloudflare.com. VaultWeave checks the returned success result, hostname, timestamp, action and challenge identifier.

[Turnstile documentation](https://developers.cloudflare.com/turnstile/), [Cloudflare Self-Serve Subscription Agreement](https://www.cloudflare.com/terms/), [Turnstile Privacy Addendum](https://www.cloudflare.com/turnstile-privacy-policy/).

= Google reCAPTCHA =

When reCAPTCHA is selected, the browser loads the Google widget from www.google.com with the configured public site key. Enterprise score keys also supply an action label. Browser requests disclose connection and browser information to Google. The widget may use cookies and device or interaction signals for risk analysis.

The browser returns the widget response token to WordPress. In Classic v2 mode, WordPress sends the response token and configured Classic secret to Google Siteverify at www.google.com. This mode uses an existing Classic key. VaultWeave checks the returned success result, hostname and timestamp.

Enterprise mode uses Google Cloud Fraud Defense, formerly reCAPTCHA Enterprise. WordPress sends the response token and public site key to recaptchaenterprise.googleapis.com in the configured Google Cloud project. Score keys also send the expected action. The request uses the configured API key or bearer token for authorization. VaultWeave checks token validity, hostname and creation time, and also checks the action and risk score for score keys.

[Classic reCAPTCHA documentation](https://developers.google.com/recaptcha/intro/), [Google Terms of Service](https://policies.google.com/terms), [Google Privacy Policy](https://policies.google.com/privacy).

[Google Cloud Fraud Defense documentation](https://docs.cloud.google.com/recaptcha/docs/faq), [Google Cloud service terms](https://cloud.google.com/terms/service-terms), [Cloud Data Processing Addendum](https://cloud.google.com/terms/data-processing-addendum).

VaultWeave's verification requests omit a separate visitor IP field. WordPress passwords, registration details, private download links, and uploaded or protected file contents stay out of these verification payloads.

== Changelog ==

= 1.0.0 =

Initial version under development. Final release notes will describe the verified distribution.

== Credits ==

The provisional shield icon is by Nur syifa fauziah from Flaticon. Attribution and the source link are included in assets/images/credits.txt.
