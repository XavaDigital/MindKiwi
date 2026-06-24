=== Trainer Access Gate ===
Contributors: xavadigital
Tags: access, gate, email verification, magic link, content protection
Requires at least: 5.8
Tested up to: 6.5
Requires PHP: 7.2
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

An honour-system access gate. Visitors self-register with name + email, agree to your
terms, and receive a reusable, email-verified magic link that unlocks gated content and
remembers their device.

== Description ==

Trainer Access Gate is NOT a login system. There are no WordPress accounts and no
passwords. It is an honour-system access gate whose real control is a recorded,
email-verified agreement and its audit trail.

How it works:

1. A visitor lands on a gated page and sees a short form: Name, Email, and an agreement
   checkbox.
2. On submit, they receive a reusable "magic link" by email. You (the operator) receive
   a notification of the signup.
3. Clicking the link verifies their email, unlocks the content, and sets a signed cookie
   on that device so they don't have to click the link again on future visits.
4. On a new device, they simply reopen the same email and click the link again. No
   re-signup is needed.

== IMPORTANT: read before relying on this ==

* This is an HONOUR SYSTEM. Email is not a hard barrier. Once a file (e.g. a manual) is
  downloaded it can still be shared. The deterrent is the recorded agreement + audit
  trail, NOT technical enforcement.
* SMTP IS REQUIRED. Access depends on email being delivered. You MUST configure reliable
  email sending (for example the free "WP Mail SMTP" plugin). The default PHP mail
  function is not reliable enough.
* PRIVACY. The plugin stores personal data (name, email, IP address). Add a line to your
  privacy policy. In New Zealand, the Privacy Act 2020 applies to you as the operator.

== Installation ==

1. Upload `trainer-access-gate.php` to the `/wp-content/plugins/` directory (or install
   the zip via Plugins -> Add New -> Upload).
2. Activate the plugin through the "Plugins" menu in WordPress.
3. Go to "Trainer Access -> Settings" and set your notification email, From name/address,
   agreement text, and thank-you message.
4. Configure an SMTP plugin so email is delivered reliably.
5. Choose how to protect the page (see "Gating options" below).

== Gating options ==

There are two ways to gate content. Pick whichever fits the page.

1. SHORTCODE - gate PART of a page.

   Wrap the protected content in the shortcode:

       [trainer_gate]
       ...your protected download links / content here...
       [/trainer_gate]

   Everything outside the shortcode stays public; everything inside is gated.
   Good for classic content and Gutenberg blocks typed inside the shortcode.

2. WHOLE-PAGE GATE - gate the ENTIRE page (recommended for Elementor).

   When editing a page, find the "Trainer Access" box (in the sidebar of the block
   editor, or the side column of the classic editor) and tick "Gate this entire page".
   The whole page is then hidden behind the access form until the visitor is verified.

   This works with ANY page builder - Elementor, Gutenberg, Divi, Beaver Builder, or
   the classic editor - because the page's design is never rendered to a visitor who
   does not have access.

   Layout of the gated page is controlled in Trainer Access -> Settings:

   * Whole-page gate: hero - paste an Elementor template shortcode (e.g.
     [elementor-template id="123"]) to show a hero banner full-width above the form.
     Use this when you have a transparent or overlapping Elementor Pro header bar that
     needs a background behind it. Plain HTML and other shortcodes also work.
   * Whole-page gate: content height - a CSS length (default 70vh) that makes the
     content area fill the page so the footer drops to the bottom instead of riding up.
     Set 100vh for a full screen.
   * Whole-page gate: top spacing - pixels of space above the form. Increase this if
     your header bar overlaps the top of the form and you are NOT using a hero.

== Builder compatibility (important) ==

* GUTENBERG (block editor): Both options work. For part-of-page gating, the shortcode
  works but is fiddly to wrap around several blocks; for whole pages, use the
  "Gate this entire page" tickbox - it is cleaner.

* ELEMENTOR: Use the "Gate this entire page" tickbox. The [trainer_gate] shortcode
  CANNOT wrap an Elementor-designed section, because Elementor stores its layout
  separately from the normal page content - there is no way to wrap a shortcode around
  Elementor widgets. Set the tickbox from the standard WordPress edit screen (you can
  reach it from "Edit" in the WordPress dashboard, not inside the Elementor canvas).

* CLASSIC EDITOR / other builders: Either option works.

== Managing access ==

* "Trainer Access -> Access Log" lists everyone who has signed up, with status, signup /
  verification / last-visited times, visit counts, and IPs. You can filter by status,
  sort, and export a CSV.
* Per-row actions:
  * Resend link  - email a fresh access link to that person.
  * Revoke       - immediately stops their existing link and cookies from working, while
                   keeping their history.
  * Delete       - permanently removes the record; they lose access.

== Settings ==

* Notification recipient - where signup notifications are sent.
* From name / address     - the From header on outgoing emails.
* Agreement text          - shown beside the checkbox. Editing it bumps the stored
                            "agreement version" so existing records keep the version they
                            originally accepted.
* Thank-you message       - shown after signup (mention checking the spam folder).
* Cookie duration         - how long a verified device is remembered (default 365 days).
* Magic link lifetime     - how long links remain valid (default 365 days, or
                            "indefinite").
* Visit counting mode     - "Debounced" counts at most once per 30 minutes; "Every view"
                            counts every page view.
* Delete data on uninstall - off by default; turn on only if you want all records and
                            settings removed when the plugin is deleted.

== Frequently Asked Questions ==

= Does this stop people sharing the downloaded manual? =
No. No plugin can. The control is the agreement they accept and the recorded audit trail.

= A visitor says they never got the email. =
Almost always an email-delivery problem. Confirm your SMTP plugin is configured and
sending. Ask them to check spam/junk. You can also use "Resend link" from the Access Log.

= Someone signed up with the same email twice. =
By design, no duplicate is created. The existing record is kept and a fresh link is sent.

== Changelog ==

= 1.0.0 =
* Initial release.
