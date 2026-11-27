=== BadgerScan ===
Contributors: cyberbadger
Tags: security, vulnerability, hardening, scanner, malware
Requires at least: 5.8
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 0.5.29
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

See your site the way an attacker does and the way only an admin can, reconciled into one honest A to F grade.

== Description ==

Most WordPress security plugins look at your site from one side. A scanner on the outside sees your headers and certificate but has to guess at your versions. A plugin on the inside knows your exact versions but cannot see what your server actually serves to a visitor.

**BadgerScan looks from both sides and reconciles the two into a single grade.** That reconciliation is the point, because the two views disagree more often than you would expect, and the disagreement is usually the interesting part:

* A weakness that is real inside but **blocked at your web server** stops dragging your grade down, instead of scaring you about something visitors cannot reach.
* A setting that looks correct inside but is **not actually enforced** where it counts is caught, instead of passing quietly.
* An outdated component the outside scan can only guess at is confirmed by the **exact version** read from inside.

It is strictly **read-only about your site**. It never edits one of your files, changes one of your settings, or touches your content, and it reports findings rather than content: versions, counts, and flags, never your posts, usernames, or passwords. The only things it writes are its own: your consent flag, your connect key, and its cached scan results.

It checks:

* WordPress core, plugin, and theme versions and pending updates
* Admin accounts, the "admin" username, and open registration
* Configuration: WP_DEBUG, the dashboard file editor, XML-RPC, table prefix
* Exposure: backup files, debug logs, and readme.html sitting in the web root
* Transport: HTTPS

**It is read-only and data-minimized.** It reports versions, counts, and flags only. It never reads, stores, or transmits your post content, usernames in bulk, or passwords, and it never changes one of your settings, edits one of your files, or alters your content. It stores only its own options and cached results.

= Free vs Pro =

The scan and grade are **free**, with no account required. Connect a BadgerScan account to unlock **Pro**:

* **The full report:** the outside view of what your site shows the public internet (DNS, email, TLS, headers, exposed files, from public data only) combined with the inside view, as a branded PDF you can keep or hand to a client
* **The specific CVE IDs and fixes** for your exact plugin, theme, and core versions
* **Email alerts** the moment your grade drops or a new CVE hits a version you run
* Full scan history in your dashboard, so you can see the trend rather than one snapshot

BadgerScan Pro is C$10/mo per site.

CyberBadger, who make BadgerScan, also do the fixing for people who would rather hand it over: a one-off analyst review with a remediation plan, or fully managed WordPress upkeep. Those are services, not plugin features, and nothing in the plugin depends on them.

== Installation ==

1. In your WordPress dashboard, go to Plugins, then Add New, then Upload Plugin, and choose the BadgerScan .zip file. (Or copy the `badgerscan` folder into `wp-content/plugins/` over SFTP.)
2. Activate BadgerScan from the Plugins screen.
3. Open the BadgerScan item in your wp-admin menu and click Run security scan. Your grade and findings appear in a minute or two. No account is required.
4. Optional: create an account at https://badgerscan.cyberbadger.ca/account, add this site there to get its connect key, and paste it into the BadgerScan screen to add the combined outside-plus-inside grade, scan history, alerts, and the specific CVEs for your versions.

== External services / Privacy ==

BadgerScan relies on the BadgerScan service operated by CyberBadger (https://badgerscan.cyberbadger.ca) to score your scan and, if you connect an account, to store your history and send reports.

* **What is sent:** your site URL, the plugin version, the WordPress core/plugin/theme versions and counts, the configuration and exposure flags listed above, and the file names of any suspicious, modified, or out-of-place files we flag (for example a PHP file in your uploads folder). If you have connected an account, your connect key.
* **What is never sent:** post or page content, usernames in bulk, passwords, or other personal data.
* **When:** when you run a scan. That means a manual click, or the automatic daily scan once you have consented by running your first scan. Never on install, and never before you consent. You can switch this off on the BadgerScan screen at any time; that stops the daily scan and the polling below.
* **Polling (connected accounts only):** if you have connected an account, the plugin also asks the service every 15 minutes whether you have requested a re-scan from your dashboard. That request sends your site address, the plugin version, and your connect key, and nothing else. It runs a scan only if you asked for one, and it stops entirely if you switch automatic contact off.
* **Why:** to calculate your grade and, for Pro, to save history and send alerts.

Terms: https://badgerscan.cyberbadger.ca/terms
Privacy: https://badgerscan.cyberbadger.ca/privacy

== Frequently Asked Questions ==

= Does it change anything on my site? =

No. Every check is read-only. It reads WordPress state and reports on it; it never edits your files, your settings, or your content. Like any plugin it does store its own settings (your consent flag, your connect key) and caches its last result, and it removes all of them when you delete it.

= Do I need an account? =

No. Every check, the grade, and the automatic daily scan all work with no account. An account adds what the service does for you: the combined outside-plus-inside grade, scan history, email alerts, and the specific CVEs.

= Why does the plugin's code contain words like eval and base64_decode? =

Because it looks for them. Part of the scan reads files in your uploads folder and checks whether any of them contain the code patterns a PHP backdoor uses. Those patterns have to appear in our source as plain text so we can search for them. BadgerScan never calls any of them: it has no eval, no base64_decode, and no shell access anywhere. They are kept readable, in one clearly labelled list, rather than disguised to slip past a scanner.

= What data leaves my site? =

Only read-only findings (versions, counts, and flags) plus your site URL, sent to the BadgerScan service to compute your grade. Never your content, usernames, or passwords. See the External services section above.

= How do I connect my account? =

Create a free account at https://badgerscan.cyberbadger.ca/account, add this site to get its connect key (each site has its own), and paste it into the BadgerScan screen in wp-admin.

== Screenshots ==

1. Your security grade and the "Fix these first" priorities, right inside wp-admin.
2. The full findings list: each item graded, with the evidence and a plain-language fix.
3. The scan screen in wp-admin: a clear "what gets sent" disclosure before any scan, plus your connected-account status.

== Changelog ==

= 0.5.29 =
* Security hardening from a full audit of the plugin. Nothing was reachable by visitors, subscribers or other sites. These changes close ways an attacker who already has a foothold on a site could hide from the scan, and tighten how the plugin talks to the BadgerScan service.
* The core integrity check now covers every core file. It used to stop after 2,500 files, which left about 300 (some in wp-admin) unchecked while still reporting a pass.
* New: PHP files inside wp-admin or wp-includes that are not part of WordPress are now reported. A backdoor added next to the core files never showed up as a modified core file. Leftovers from an older release are a warning; only code that runs what a visitor sends it is critical.
* Core checksums now come from the language package WordPress was installed from, not the site's display language, so a site whose language was changed after install no longer gets a false "core files do not match".
* A core file replaced by something that is not a regular file can no longer stall the integrity check.
* Core checksums are now accepted only over a verified HTTPS connection. When they cannot be fetched, the scan says so instead of skipping the check silently.
* The uploads check now reads every PHP file in full, including ones named index.php. It recognises more PHP file extensions (including double ones such as shell.php.jpg), matches backdoor code whatever its capitalisation, spacing or comments, and flags .htaccess or .user.ini files that make uploads run as code. A suspicious file no longer hides the count of other PHP files, and ordinary JavaScript or text that merely mentions a function name is no longer flagged.
* Folders in uploads, wp-admin or wp-includes that the scan cannot read are now reported instead of being skipped silently.
* A special file such as a named pipe in the uploads folder can no longer stall a scan.
* Requests to the BadgerScan service now always verify its certificate, even if another plugin switches certificate checks off, and never follow a redirect, so your connect key only ever goes to the BadgerScan service.
* On multisite, the BadgerScan screen now says when automatic scans are paused and how to turn them back on.
* A re-scan requested from your dashboard now runs at most once every 30 minutes.
* On multisite, only network administrators can run scans or connect an account, because the scan covers the whole network. Automatic scans on sites a sub-site administrator set up pause until a network administrator runs a scan once.
* A very long file path or version string can no longer make the whole scan fail.
* Each site now has its own connect key, from your BadgerScan dashboard. The screen explains when a key belongs to a different site, or when an old account-wide key cannot add a new site.
* A subscriber account that happens to be named "admin" is no longer flagged.

= 0.5.28 =
* Corrected the sensitive-files finding. It said the outside scan checks whether those files can be downloaded, but the outside scan does not request them. The finding now says only what the plugin can see: the files exist in your web root. The severity is unchanged.

= 0.5.27 =
* Internal: restored a code-analysis annotation that was dropped in 0.5.23, so the bounded execution-time guard no longer shows up as an unexplained warning in WordPress's Plugin Check.

= 0.5.26 =
* The note on the connect form no longer promises a daily scan when you have switched automatic contact off.
* Tidied two internal comments that still described how the automatic-contact switch worked before 0.5.25, and one duplicated style rule.

= 0.5.25 =
* Switching automatic contact off now stays off. Previously, connecting or disconnecting an account afterwards re-recorded your consent and quietly restarted the 15-minute dashboard check, while the screen still showed it switched off.
* That switch now clearly governs both automatic behaviours, the daily scan and the dashboard re-scan check, rather than appearing to control only the daily scan.
* The on-screen notice now says that a scan also happens once a day without a click, unless you switch it off.
* Deleting the plugin from a multisite network now removes its scheduled jobs from every site, not just the one it was deleted from.

= 0.5.24 =
* Fixed: connecting or disconnecting an account switched the automatic daily scan off, because those forms share a handler with the scan form and did not carry the new daily-scan checkbox. Connecting an account no longer disables the automation it enables.
* On a multisite network, the daily scan is now scheduled on every site rather than only the one the plugin was activated from.
* Corrected the data list in this readme: the plugin no longer sends an email address, and it does send the plugin version and the names of any suspicious files it flags.
* Added an FAQ entry explaining why the plugin's own code contains words like eval and base64_decode (it searches for them; it never runs them).
* Stopped writing a cached scan result that nothing read back.

= 0.5.23 =
* You can now switch the automatic daily scan off from the BadgerScan screen. Before this, running one scan started a daily one with no way to stop it short of deactivating the plugin.
* The 15-minute check for re-scans you queue from your dashboard is now described in the plugin and in this readme. It was never hidden, but it was not written down either.
* Corrected the "read-only" wording. Every check is still read-only about your site and nothing about your files, settings, or content is ever changed, but the plugin does store its own settings and cached results, and saying it never writes to the database at all was too broad.
* Restored a WordPress file the previous release removed by mistake, which had silently stopped the core-integrity and auto-update checks from running on the automatic daily scan.
* Deleting the plugin now clears its data from every site in a multisite network, not just the current one.
* Scanning no longer forces a WordPress update check on every run, and no longer removes the PHP time limit outright.

= 0.5.22 =
* The sensitive-files finding now says those files are present in your web root, rather than claiming they are reachable from the web. From inside your site we can only see that the file exists; whether your server actually serves it is something only the outside scan can confirm. The severity is unchanged, because a credentials file sitting in the web root is a real risk whether or not a rule currently blocks it.
* Removed two unnecessary WordPress admin file loads.

= 0.5.21 =
* The admin page's styles are now tied to the screen identifier WordPress itself assigns, instead of one assumed in advance, so they cannot fail to load.

= 0.5.20 =
* Compatibility: the one place that still passed the autoload setting as a string now passes a boolean, matching every other option write in the plugin and the form newer WordPress versions expect.

= 0.5.19 =
* The automatic daily scan now runs for every site that has consented, not only sites with an account. It was built-in functionality gated behind connecting, which the WordPress.org guidelines do not allow, and there was no good reason for it: the scan result is useful on its own. Consent is still required, because the scan contacts an external service.
* The admin page's styles are now delivered through WordPress's own enqueue system instead of an inline style tag.
* The uploads folder is now located through WordPress rather than assumed to be wp-content/uploads, so the check behaves correctly on multisite and on installs with a custom uploads path.
* Removed leftover references to the closed beta.

= 0.5.18 =
* Hardening and code-quality pass ahead of the WordPress.org listing. The one user-visible effect is none: no check, grade, or finding changes.
* The status glyph beside each finding is now escaped on output like every other value we print, rather than emitted as a raw HTML entity.
* Moving the stored connect key off autoload no longer needs a direct database write, and no longer depends on a function only present in WordPress 6.4 and later.

= 0.5.17 =
* Fairer XML-RPC reporting: if Jetpack or VaultPress is active (including network-activated on multisite), XML-RPC being enabled is now reported as expected rather than as a weakness, since those plugins need it to work. The advice becomes how to contain the risk without breaking them, such as allowing only that plugin's IP ranges or rate-limiting logins. Sites without such a plugin still get the finding, now worded around what actually makes XML-RPC risky.
* readme.html is now reported as "present in your web root" rather than as a confirmed disclosure. Whether visitors can actually read it is your web server's decision, which only the full outside scan can see, so the plugin no longer claims an exposure it cannot observe. The advice leads with blocking it at the web server, since deleting the file needs file access that managed hosting often does not give you.

= 0.5.16 =
* New informational check: your report now notes how many of your active plugins are not set to auto-update (and calls it out if plugin auto-updates are turned off for the whole site). Auto-updates apply security fixes without waiting on a person. This is context only and never affects your grade, since leaving auto-updates off can be a deliberate choice. It reflects the effective setting, so a managed host that patches for you is not counted as missing.

= 0.5.15 =
* The core integrity check no longer raises a false "core files do not match" alarm while a WordPress update is installing. A core update briefly leaves your site a mix of two releases, which used to look like modified files for a scan run in that moment. The check now confirms each changed file against the official checksums for both your current version and the version being installed: if every change matches the incoming release it reports "core update in progress" and invites a re-scan, while a file that matches no official release still surfaces as a critical finding. The decision is based only on WordPress.org's official checksums, never on any local file, so it cannot be tricked into staying quiet.

Older entries have moved to changelog.txt, which ships with the plugin.
