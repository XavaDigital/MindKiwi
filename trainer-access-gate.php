<?php
/**
 * Plugin Name:       Trainer Access Gate
 * Plugin URI:        https://example.com/trainer-access-gate
 * Description:       Honour-system access gate. Visitors self-register with name + email, agree to terms, and receive a reusable, email-verified magic link that unlocks gated content and remembers their device via a signed cookie. Not a login system — the control is the recorded, email-verified agreement and its audit trail.
 * Version:           1.0.0
 * Requires at least: 5.8
 * Requires PHP:      7.2
 * Author:            Xava Digital
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       trainer-access-gate
 *
 * @package TrainerAccessGate
 *
 * IMPORTANT (honour system): This plugin does NOT provide hard download protection.
 * Once a manual is downloaded it can be shared. The deterrent is the email-verified
 * agreement + audit trail, not technical enforcement. Reliable email delivery (SMTP,
 * e.g. WP Mail SMTP) is a hard requirement because access depends on email arriving.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit; // No direct access.
}

if ( ! class_exists( 'Trainer_Access_Gate' ) ) :

	/**
	 * Main plugin class. Single-instance, self-contained.
	 */
	final class Trainer_Access_Gate {

		const VERSION       = '1.0.0';
		const OPTION_KEY    = 'trainer_access_options';
		const SECRET_KEY    = 'trainer_access_secret';
		const DB_VERSION    = '1.0.0';
		const DB_VER_OPTION = 'trainer_access_db_version';
		const COOKIE_NAME   = 'trainer_access';
		const NONCE_ACTION  = 'trainer_access_signup';
		const TOKEN_QUERY   = 'trainer_token';
		const SIGNUP_FLAG   = 'trainer_signup';
		const DEBOUNCE_MIN  = 30; // Minutes; "Every view" mode bypasses this.
		const META_GATED    = '_trainer_access_gated'; // Per-page "gate the whole page" flag.
		const META_NONCE    = 'trainer_access_meta_nonce';

		/**
		 * Singleton instance.
		 *
		 * @var Trainer_Access_Gate
		 */
		private static $instance = null;

		/**
		 * Per-request state, populated early on template_redirect and consumed by the shortcode.
		 *
		 * @var bool
		 */
		private $access_granted = false;

		/**
		 * The access record matched for this request (cookie or token), if any.
		 *
		 * @var object|null
		 */
		private $record = null;

		/**
		 * A user-facing notice key to render with the gate UI (e.g. 'invalid_link').
		 *
		 * @var string
		 */
		private $notice = '';

		/**
		 * Validation errors for the signup form, keyed by field.
		 *
		 * @var array
		 */
		private $form_errors = array();

		/**
		 * Sticky form values to repopulate after a validation error.
		 *
		 * @var array
		 */
		private $form_values = array( 'name' => '', 'email' => '' );

		/**
		 * Whether this request has already counted a visit (so multiple gates on one page —
		 * e.g. page-level + shortcode — don't double-count).
		 *
		 * @var bool
		 */
		private $visit_counted = false;

		/**
		 * Singleton accessor.
		 *
		 * @return Trainer_Access_Gate
		 */
		public static function instance() {
			if ( null === self::$instance ) {
				self::$instance = new self();
			}
			return self::$instance;
		}

		/**
		 * Wire up hooks.
		 */
		private function __construct() {
			// Front-end: process token/cookie/signup before any output (cookies need headers).
			add_action( 'template_redirect', array( $this, 'handle_front_request' ), 1 );

			// Page-level gate: short-circuit the whole page before the builder renders it.
			add_action( 'template_redirect', array( $this, 'maybe_render_page_gate' ), 20 );

			// Shortcode renders the gate or the protected content.
			add_shortcode( 'trainer_gate', array( $this, 'shortcode_gate' ) );

			// Per-page "gate this whole page" meta box (works with any builder, incl. Elementor).
			add_action( 'add_meta_boxes', array( $this, 'register_meta_box' ) );
			add_action( 'save_post', array( $this, 'save_meta_box' ), 10, 2 );

			// Admin.
			add_action( 'admin_menu', array( $this, 'register_admin_menu' ) );
			add_action( 'admin_init', array( $this, 'register_settings' ) );
			add_action( 'admin_init', array( $this, 'maybe_upgrade' ) );

			// Admin-post handlers (export + row actions).
			add_action( 'admin_post_trainer_access_export', array( $this, 'handle_csv_export' ) );
			add_action( 'admin_post_trainer_access_row_action', array( $this, 'handle_row_action' ) );

			// Front-end styles (tiny, inline-enqueued only when needed via shortcode).
			add_action( 'wp_enqueue_scripts', array( $this, 'register_assets' ) );
		}

		/* ---------------------------------------------------------------------
		 * Activation / Uninstall
		 * ------------------------------------------------------------------- */

		/**
		 * Activation: create table, seed options and secret.
		 */
		public static function activate() {
			self::create_table();
			self::seed_options();
			self::ensure_secret();
			update_option( self::DB_VER_OPTION, self::DB_VERSION );
		}

		/**
		 * Run dbDelta when the stored schema version is behind (handles plugin updates
		 * without requiring a deactivate/reactivate cycle).
		 */
		public function maybe_upgrade() {
			if ( get_option( self::DB_VER_OPTION ) === self::DB_VERSION ) {
				return;
			}
			self::create_table();
			self::ensure_secret();
			update_option( self::DB_VER_OPTION, self::DB_VERSION );
		}

		/**
		 * Custom table name.
		 *
		 * @return string
		 */
		public static function table_name() {
			global $wpdb;
			return $wpdb->prefix . 'trainer_access';
		}

		/**
		 * Create / migrate the access table via dbDelta().
		 */
		private static function create_table() {
			global $wpdb;
			require_once ABSPATH . 'wp-admin/includes/upgrade.php';

			$table           = self::table_name();
			$charset_collate = $wpdb->get_charset_collate();

			// Note: dbDelta is whitespace/format sensitive — two spaces after PRIMARY KEY, keys on own lines.
			$sql = "CREATE TABLE {$table} (
				id BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
				name VARCHAR(191) NOT NULL DEFAULT '',
				email VARCHAR(191) NOT NULL DEFAULT '',
				token_hash CHAR(64) NOT NULL DEFAULT '',
				agreement_version VARCHAR(20) NOT NULL DEFAULT '',
				status VARCHAR(20) NOT NULL DEFAULT 'unverified',
				created_at DATETIME NULL DEFAULT NULL,
				verified_at DATETIME NULL DEFAULT NULL,
				last_visited_at DATETIME NULL DEFAULT NULL,
				visit_count INT(11) NOT NULL DEFAULT 0,
				signup_ip VARCHAR(45) NOT NULL DEFAULT '',
				last_ip VARCHAR(45) NULL DEFAULT NULL,
				user_agent VARCHAR(255) NULL DEFAULT NULL,
				signup_url VARCHAR(255) NULL DEFAULT NULL,
				PRIMARY KEY  (id),
				KEY email (email),
				KEY token_hash (token_hash),
				KEY status (status)
			) {$charset_collate};";

			dbDelta( $sql );
		}

		/**
		 * Seed default options on first activation (without clobbering existing settings).
		 */
		private static function seed_options() {
			$existing = get_option( self::OPTION_KEY );
			if ( is_array( $existing ) ) {
				return;
			}
			update_option( self::OPTION_KEY, self::default_options() );
		}

		/**
		 * Default option set.
		 *
		 * @return array
		 */
		private static function default_options() {
			$admin_email = get_option( 'admin_email' );
			return array(
				'notify_email'        => $admin_email,
				'from_name'           => get_bloginfo( 'name' ),
				'from_email'          => $admin_email,
				'agreement_text'      => __( 'I agree to use these training materials responsibly and not to share, redistribute, or republish them. I understand that my access is recorded.', 'trainer-access-gate' ),
				'agreement_version'   => 1,
				'thankyou_text'       => __( 'Thanks! Please check your inbox for your access link. If it has not arrived within a few minutes, please check your spam or junk folder.', 'trainer-access-gate' ),
				'cookie_days'         => 365,
				'link_days'           => '365', // Integer string of days, or the literal 'indefinite'.
				'visit_mode'          => 'debounced', // 'debounced' | 'every'.
				'delete_on_uninstall' => 0,
				// Page-level gate layout (only affects whole-page gating, not the shortcode).
				'gate_hero'           => '', // HTML/shortcode shown full-width above the form, e.g. [elementor-template id="123"].
				'gate_min_height'     => '70vh', // CSS length; fills the page so the footer drops to the bottom.
				'gate_top_padding'    => 0, // Pixels of top spacing to clear an overlapping/transparent header bar.
			);
		}

		/**
		 * Ensure an HMAC secret exists (autoloaded option, combined with wp_salt at use time).
		 */
		private static function ensure_secret() {
			if ( ! get_option( self::SECRET_KEY ) ) {
				$secret = function_exists( 'random_bytes' )
					? bin2hex( random_bytes( 32 ) )
					: wp_generate_password( 64, true, true );
				update_option( self::SECRET_KEY, $secret, true );
			}
		}

		/**
		 * Uninstall callback — registered via register_uninstall_hook in the bootstrap.
		 * Only deletes data when the admin opted in.
		 */
		public static function uninstall() {
			$options = get_option( self::OPTION_KEY );
			$delete  = is_array( $options ) && ! empty( $options['delete_on_uninstall'] );

			if ( ! $delete ) {
				return;
			}

			global $wpdb;
			$table = self::table_name();
			// Table name is built from a constant + wpdb prefix; not user input.
			$wpdb->query( "DROP TABLE IF EXISTS {$table}" ); // phpcs:ignore WordPress.DB.PreparedSQL

			delete_option( self::OPTION_KEY );
			delete_option( self::SECRET_KEY );
			delete_option( self::DB_VER_OPTION );
		}

		/* ---------------------------------------------------------------------
		 * Options helpers
		 * ------------------------------------------------------------------- */

		/**
		 * Get all options merged over defaults.
		 *
		 * @return array
		 */
		public function options() {
			$saved = get_option( self::OPTION_KEY );
			if ( ! is_array( $saved ) ) {
				$saved = array();
			}
			return wp_parse_args( $saved, self::default_options() );
		}

		/**
		 * Get a single option value.
		 *
		 * @param string $key Option key.
		 * @return mixed
		 */
		public function opt( $key ) {
			$opts = $this->options();
			return isset( $opts[ $key ] ) ? $opts[ $key ] : null;
		}

		/* ---------------------------------------------------------------------
		 * Front-end request handling (runs early, before output)
		 * ------------------------------------------------------------------- */

		/**
		 * Process magic-link tokens, signup POSTs, and validate cookies before any output.
		 */
		public function handle_front_request() {
			if ( is_admin() ) {
				return;
			}

			// 1) Magic-link click — verifies, sets cookie, then redirects to a clean URL.
			if ( isset( $_GET[ self::TOKEN_QUERY ] ) ) {
				$this->process_token( sanitize_text_field( wp_unslash( $_GET[ self::TOKEN_QUERY ] ) ) );
				// process_token() either redirects (exit) or sets $this->notice and falls through.
			}

			// 2) Signup form submission.
			if ( isset( $_SERVER['REQUEST_METHOD'] ) && 'POST' === $_SERVER['REQUEST_METHOD']
				&& isset( $_POST['trainer_access_submit'] ) ) {
				$this->process_signup();
				// On success this redirects (exit); on error it populates $this->form_errors.
			}

			// 3) Cookie validation for returning, verified devices.
			$this->validate_cookie();
		}

		/**
		 * Validate the magic-link token: verify the record, set the cookie, redirect clean.
		 *
		 * @param string $raw_token Raw token from the query string.
		 */
		private function process_token( $raw_token ) {
			$raw_token = trim( $raw_token );

			if ( '' === $raw_token || ! ctype_xdigit( $raw_token ) ) {
				$this->notice = 'invalid_link';
				return;
			}

			$record = $this->get_record_by_token( $raw_token );

			if ( ! $record ) {
				$this->notice = 'invalid_link';
				return;
			}

			// Enforce magic-link lifetime (reusable within window; measured from signup).
			if ( $this->token_expired( $record ) ) {
				$this->notice = 'invalid_link';
				return;
			}

			$now = current_time( 'mysql' );

			if ( 'verified' !== $record->status ) {
				global $wpdb;
				$wpdb->update(
					self::table_name(),
					array(
						'status'      => 'verified',
						'verified_at' => $now,
					),
					array( 'id' => $record->id ),
					array( '%s', '%s' ),
					array( '%d' )
				);
				$record->status      = 'verified';
				$record->verified_at = $now;
			}

			// Set the signed cookie for this device, then count the first visit.
			$this->set_access_cookie( $record );
			$this->count_visit( $record );

			// Redirect to the clean URL (token stripped) to keep it out of history/referrers.
			$clean = remove_query_arg( self::TOKEN_QUERY );
			wp_safe_redirect( $clean );
			exit;
		}

		/**
		 * Handle a signup form submission.
		 */
		private function process_signup() {
			// CSRF.
			if ( ! isset( $_POST['trainer_nonce'] )
				|| ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['trainer_nonce'] ) ), self::NONCE_ACTION ) ) {
				$this->form_errors['general'] = __( 'Your session expired. Please try again.', 'trainer-access-gate' );
				return;
			}

			// Honeypot — bots fill hidden fields; humans never see it.
			if ( ! empty( $_POST['trainer_website'] ) ) {
				// Silently pretend success to waste the bot's time.
				$this->redirect_thankyou();
			}

			$name  = isset( $_POST['trainer_name'] ) ? sanitize_text_field( wp_unslash( $_POST['trainer_name'] ) ) : '';
			$email = isset( $_POST['trainer_email'] ) ? sanitize_email( wp_unslash( $_POST['trainer_email'] ) ) : '';
			$agree = ! empty( $_POST['trainer_agree'] );

			$this->form_values = array( 'name' => $name, 'email' => $email );

			if ( '' === $name ) {
				$this->form_errors['name'] = __( 'Please enter your name.', 'trainer-access-gate' );
			}
			if ( '' === $email || ! is_email( $email ) ) {
				$this->form_errors['email'] = __( 'Please enter a valid email address.', 'trainer-access-gate' );
			}
			if ( ! $agree ) {
				$this->form_errors['agree'] = __( 'You must agree to the terms to continue.', 'trainer-access-gate' );
			}

			if ( ! empty( $this->form_errors ) ) {
				return;
			}

			// Per-IP throttle to stop bots fanning out emails.
			if ( $this->is_throttled() ) {
				$this->form_errors['general'] = __( 'Too many requests from your network. Please try again later.', 'trainer-access-gate' );
				return;
			}

			$email = strtolower( $email );
			$now   = current_time( 'mysql' );
			$ip    = $this->client_ip();
			$ua    = isset( $_SERVER['HTTP_USER_AGENT'] )
				? substr( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ), 0, 255 )
				: '';
			$url   = substr( $this->current_url(), 0, 255 );

			$existing = $this->get_record_by_email( $email );

			if ( $existing ) {
				// Duplicate email (default behaviour, §3.5): re-send link, do not duplicate or
				// reset created_at / agreement_version / visit stats. We mint a fresh raw token
				// (we only stored the old one's hash, so we can't re-send the original) and email it.
				$raw_token = $this->mint_token_for( $existing->id );
				$existing  = $this->get_record_by_id( $existing->id );
				$this->bump_throttle();
				$this->send_visitor_email( $existing, $raw_token );
				$this->redirect_thankyou();
			}

			// New record.
			$raw_token  = $this->generate_token();
			$token_hash = $this->hash_token( $raw_token );

			global $wpdb;
			$inserted = $wpdb->insert(
				self::table_name(),
				array(
					'name'              => $name,
					'email'             => $email,
					'token_hash'        => $token_hash,
					'agreement_version' => (string) $this->opt( 'agreement_version' ),
					'status'            => 'unverified',
					'created_at'        => $now,
					'signup_ip'         => $ip,
					'user_agent'        => $ua,
					'signup_url'        => $url,
				),
				array( '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s' )
			);

			if ( ! $inserted ) {
				$this->form_errors['general'] = __( 'Something went wrong saving your details. Please try again.', 'trainer-access-gate' );
				return;
			}

			$record     = $this->get_record_by_id( (int) $wpdb->insert_id );
			$this->bump_throttle();

			$this->send_visitor_email( $record, $raw_token );
			$this->send_client_notification( $record );

			$this->redirect_thankyou();
		}

		/**
		 * Redirect (PRG) to the thank-you state and exit.
		 */
		private function redirect_thankyou() {
			$url = add_query_arg( self::SIGNUP_FLAG, 'thanks', remove_query_arg( self::TOKEN_QUERY ) );
			wp_safe_redirect( $url );
			exit;
		}

		/* ---------------------------------------------------------------------
		 * Tokens
		 * ------------------------------------------------------------------- */

		/**
		 * Generate a CSPRNG token (hex).
		 *
		 * @return string
		 */
		private function generate_token() {
			if ( function_exists( 'random_bytes' ) ) {
				return bin2hex( random_bytes( 32 ) );
			}
			// Fallback (very old PHP) — wp_generate_password uses a reasonable RNG.
			return bin2hex( wp_generate_password( 32, false ) . wp_generate_password( 32, true, true ) );
		}

		/**
		 * Hash a raw token for storage. Never store the raw token.
		 *
		 * @param string $raw_token Raw token.
		 * @return string 64-char hex SHA-256.
		 */
		private function hash_token( $raw_token ) {
			return hash( 'sha256', $raw_token );
		}

		/**
		 * Generate a new token, store its hash on the record, return the raw token.
		 *
		 * @param int $record_id Record id.
		 * @return string Raw token.
		 */
		private function mint_token_for( $record_id ) {
			$raw_token  = $this->generate_token();
			$token_hash = $this->hash_token( $raw_token );

			global $wpdb;
			$wpdb->update(
				self::table_name(),
				array( 'token_hash' => $token_hash ),
				array( 'id' => (int) $record_id ),
				array( '%s' ),
				array( '%d' )
			);

			return $raw_token;
		}

		/**
		 * Is the record's magic link past its lifetime window?
		 *
		 * @param object $record Record.
		 * @return bool
		 */
		private function token_expired( $record ) {
			$link_days = $this->opt( 'link_days' );
			if ( 'indefinite' === $link_days ) {
				return false;
			}
			$days = max( 1, (int) $link_days );
			$base = $record->created_at ? strtotime( $record->created_at . ' UTC' ) : 0;
			if ( ! $base ) {
				return false;
			}
			$expires = $base + ( $days * DAY_IN_SECONDS );
			return ( time() > $expires );
		}

		/* ---------------------------------------------------------------------
		 * Cookies (signed, HMAC)
		 * ------------------------------------------------------------------- */

		/**
		 * The server-side signing secret (option + wp_salt).
		 *
		 * @return string
		 */
		private function signing_secret() {
			return (string) get_option( self::SECRET_KEY ) . wp_salt( 'auth' );
		}

		/**
		 * Build the signed cookie payload for a record: id.exp.tokfrag.sig
		 * Binding to a fragment of token_hash means revoking (rotating the hash)
		 * or deleting the record invalidates existing cookies.
		 *
		 * @param object $record Record.
		 * @return string
		 */
		private function build_cookie_value( $record ) {
			$cookie_days = max( 1, (int) $this->opt( 'cookie_days' ) );
			$expiry      = time() + ( $cookie_days * DAY_IN_SECONDS );
			$tokfrag     = substr( (string) $record->token_hash, 0, 16 );
			$payload     = $record->id . '.' . $expiry . '.' . $tokfrag;
			$sig         = hash_hmac( 'sha256', $payload, $this->signing_secret() );
			return $payload . '.' . $sig;
		}

		/**
		 * Set the signed access cookie on this device.
		 *
		 * @param object $record Record.
		 */
		private function set_access_cookie( $record ) {
			$cookie_days = max( 1, (int) $this->opt( 'cookie_days' ) );
			$expiry      = time() + ( $cookie_days * DAY_IN_SECONDS );
			$value       = $this->build_cookie_value( $record );

			$secure = is_ssl();
			if ( PHP_VERSION_ID >= 70300 ) {
				setcookie(
					self::COOKIE_NAME,
					$value,
					array(
						'expires'  => $expiry,
						'path'     => defined( 'COOKIEPATH' ) ? COOKIEPATH : '/',
						'domain'   => defined( 'COOKIE_DOMAIN' ) ? COOKIE_DOMAIN : '',
						'secure'   => $secure,
						'httponly' => true,
						'samesite' => 'Lax',
					)
				);
			} else {
				setcookie(
					self::COOKIE_NAME,
					$value,
					$expiry,
					( defined( 'COOKIEPATH' ) ? COOKIEPATH : '/' ) . '; samesite=Lax',
					defined( 'COOKIE_DOMAIN' ) ? COOKIE_DOMAIN : '',
					$secure,
					true
				);
			}
			// Make it readable within this same request too.
			$_COOKIE[ self::COOKIE_NAME ] = $value;
		}

		/**
		 * Validate the access cookie and, if valid, mark access granted for this request.
		 */
		private function validate_cookie() {
			if ( $this->access_granted ) {
				return;
			}
			if ( empty( $_COOKIE[ self::COOKIE_NAME ] ) ) {
				return;
			}

			$raw   = sanitize_text_field( wp_unslash( $_COOKIE[ self::COOKIE_NAME ] ) );
			$parts = explode( '.', $raw );
			if ( count( $parts ) !== 4 ) {
				return;
			}

			list( $id, $expiry, $tokfrag, $sig ) = $parts;

			$payload  = $id . '.' . $expiry . '.' . $tokfrag;
			$expected = hash_hmac( 'sha256', $payload, $this->signing_secret() );

			if ( ! hash_equals( $expected, (string) $sig ) ) {
				return; // Tampered / forged.
			}
			if ( (int) $expiry < time() ) {
				return; // Expired.
			}

			$record = $this->get_record_by_id( (int) $id );
			if ( ! $record || 'verified' !== $record->status ) {
				return; // Deleted or no longer verified.
			}
			// Revocation check: token_hash fragment must still match.
			if ( substr( (string) $record->token_hash, 0, 16 ) !== $tokfrag ) {
				return;
			}

			$this->access_granted = true;
			$this->record         = $record;
		}

		/* ---------------------------------------------------------------------
		 * Visit tracking
		 * ------------------------------------------------------------------- */

		/**
		 * Update last-visited / IP and increment the visit count (with optional debounce).
		 *
		 * @param object $record Record.
		 */
		private function count_visit( $record ) {
			// Count at most once per request, even if several gates render (page-level + shortcode).
			if ( $this->visit_counted ) {
				return;
			}
			$this->visit_counted = true;

			$now    = current_time( 'mysql' );
			$ip     = $this->client_ip();
			$mode   = $this->opt( 'visit_mode' );
			$should = true;

			if ( 'every' !== $mode && ! empty( $record->last_visited_at ) ) {
				$last = strtotime( $record->last_visited_at . ' UTC' );
				if ( $last && ( time() - $last ) < ( self::DEBOUNCE_MIN * MINUTE_IN_SECONDS ) ) {
					$should = false;
				}
			}

			global $wpdb;
			if ( $should ) {
				$wpdb->query(
					$wpdb->prepare(
						'UPDATE ' . self::table_name() . ' SET visit_count = visit_count + 1, last_visited_at = %s, last_ip = %s WHERE id = %d',
						$now,
						$ip,
						$record->id
					)
				);
				$record->visit_count    = (int) $record->visit_count + 1;
				$record->last_visited_at = $now;
				$record->last_ip         = $ip;
			}
		}

		/* ---------------------------------------------------------------------
		 * Record queries
		 * ------------------------------------------------------------------- */

		/**
		 * Fetch a record by id.
		 *
		 * @param int $id Record id.
		 * @return object|null
		 */
		private function get_record_by_id( $id ) {
			global $wpdb;
			return $wpdb->get_row(
				$wpdb->prepare( 'SELECT * FROM ' . self::table_name() . ' WHERE id = %d', $id )
			);
		}

		/**
		 * Fetch a record by (lowercased) email.
		 *
		 * @param string $email Email.
		 * @return object|null
		 */
		private function get_record_by_email( $email ) {
			global $wpdb;
			return $wpdb->get_row(
				$wpdb->prepare( 'SELECT * FROM ' . self::table_name() . ' WHERE email = %s', strtolower( $email ) )
			);
		}

		/**
		 * Fetch a record by raw token (matched against the stored hash).
		 *
		 * @param string $raw_token Raw token.
		 * @return object|null
		 */
		private function get_record_by_token( $raw_token ) {
			global $wpdb;
			$hash = $this->hash_token( $raw_token );
			return $wpdb->get_row(
				$wpdb->prepare( 'SELECT * FROM ' . self::table_name() . ' WHERE token_hash = %s', $hash )
			);
		}

		/* ---------------------------------------------------------------------
		 * Throttle / IP helpers
		 * ------------------------------------------------------------------- */

		/**
		 * The full URL of the current (front-end) request, with our own query args stripped.
		 * Used at signup to remember which gated page to point the magic link at.
		 *
		 * @return string
		 */
		private function current_url() {
			$host = isset( $_SERVER['HTTP_HOST'] ) ? wp_unslash( $_SERVER['HTTP_HOST'] ) : '';
			$uri  = isset( $_SERVER['REQUEST_URI'] ) ? wp_unslash( $_SERVER['REQUEST_URI'] ) : '';
			if ( '' === $host || '' === $uri ) {
				return '';
			}
			$scheme = is_ssl() ? 'https' : 'http';
			$url    = $scheme . '://' . $host . $uri;
			$url    = remove_query_arg( array( self::TOKEN_QUERY, self::SIGNUP_FLAG, 'trainer_nonce' ), $url );
			return esc_url_raw( $url );
		}

		/**
		 * Sanitize a CSS length (number + allowed unit), falling back to a default.
		 *
		 * @param string $value   Candidate value, e.g. "70vh", "600px", "100%".
		 * @param string $default Fallback when invalid.
		 * @return string
		 */
		private function sanitize_css_length( $value, $default ) {
			$value = trim( (string) $value );
			if ( preg_match( '/^\d+(\.\d+)?(px|vh|vw|em|rem|%)$/', $value ) ) {
				return $value;
			}
			return $default;
		}

		/**
		 * Client IP (REMOTE_ADDR only — proxy headers are spoofable).
		 *
		 * @return string
		 */
		private function client_ip() {
			$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? wp_unslash( $_SERVER['REMOTE_ADDR'] ) : '';
			$ip = trim( $ip );
			return ( $ip && filter_var( $ip, FILTER_VALIDATE_IP ) ) ? substr( $ip, 0, 45 ) : '';
		}

		/**
		 * Max signups per IP per hour (filterable).
		 *
		 * @return int
		 */
		private function throttle_limit() {
			return (int) apply_filters( 'trainer_access_throttle_per_hour', 10 );
		}

		/**
		 * Throttle transient key for the current IP.
		 *
		 * @return string
		 */
		private function throttle_key() {
			return 'trainer_throttle_' . md5( $this->client_ip() );
		}

		/**
		 * Is the current IP over the hourly signup limit?
		 *
		 * @return bool
		 */
		private function is_throttled() {
			$count = (int) get_transient( $this->throttle_key() );
			return $count >= $this->throttle_limit();
		}

		/**
		 * Increment the per-IP signup counter for this hour.
		 */
		private function bump_throttle() {
			$key   = $this->throttle_key();
			$count = (int) get_transient( $key );
			set_transient( $key, $count + 1, HOUR_IN_SECONDS );
		}

		/* ---------------------------------------------------------------------
		 * Emails
		 * ------------------------------------------------------------------- */

		/**
		 * Standard From + HTML headers for outgoing mail.
		 *
		 * @return array
		 */
		private function mail_headers() {
			$from_name  = $this->opt( 'from_name' );
			$from_email = $this->opt( 'from_email' );
			$headers    = array( 'Content-Type: text/html; charset=UTF-8' );
			if ( $from_email && is_email( $from_email ) ) {
				$headers[] = sprintf( 'From: %s <%s>', $from_name, $from_email );
			}
			return $headers;
		}

		/**
		 * Build the magic link for a record.
		 *
		 * @param string      $raw_token Raw token.
		 * @param object|null $record    Record (used to target the gated page they signed up on).
		 * @return string
		 */
		private function magic_link( $raw_token, $record = null ) {
			// Point the link at the gated page the visitor signed up on, when known; fall back
			// to the site home. Filterable for custom routing.
			$base = ( $record && ! empty( $record->signup_url ) ) ? $record->signup_url : home_url( '/' );
			$base = apply_filters( 'trainer_access_link_base', $base, $record );
			return add_query_arg( self::TOKEN_QUERY, rawurlencode( $raw_token ), $base );
		}

		/**
		 * Send the visitor their reusable magic-link email.
		 *
		 * @param object $record    Record.
		 * @param string $raw_token Raw token.
		 */
		private function send_visitor_email( $record, $raw_token ) {
			$link      = $this->magic_link( $raw_token, $record );
			$site_name = get_bloginfo( 'name' );

			/* translators: %s: site name. */
			$subject = sprintf( __( 'Your access link for %s', 'trainer-access-gate' ), $site_name );

			$body  = '<p>' . sprintf(
				/* translators: %s: visitor name. */
				esc_html__( 'Hi %s,', 'trainer-access-gate' ),
				esc_html( $record->name )
			) . '</p>';
			$body .= '<p>' . esc_html__( 'Here is your access link. It is reusable — click it to unlock the content, and it will also work if you open this email on another device:', 'trainer-access-gate' ) . '</p>';
			$body .= '<p><a href="' . esc_url( $link ) . '">' . esc_html__( 'Open my access link', 'trainer-access-gate' ) . '</a></p>';
			$body .= '<p style="word-break:break-all;color:#555;font-size:12px;">' . esc_html( $link ) . '</p>';
			$body .= '<p>' . esc_html__( 'If you did not request this, you can safely ignore this email.', 'trainer-access-gate' ) . '</p>';

			wp_mail( $record->email, $subject, $body, $this->mail_headers() );
		}

		/**
		 * Send the client (operator) a signup notification.
		 *
		 * @param object $record Record.
		 */
		private function send_client_notification( $record ) {
			$to = $this->opt( 'notify_email' );
			if ( ! $to || ! is_email( $to ) ) {
				$to = get_option( 'admin_email' );
			}

			$subject = __( 'New trainer access signup', 'trainer-access-gate' );

			$body  = '<p>' . esc_html__( 'A new visitor has signed up for trainer access.', 'trainer-access-gate' ) . '</p>';
			$body .= '<ul>';
			$body .= '<li><strong>' . esc_html__( 'Name:', 'trainer-access-gate' ) . '</strong> ' . esc_html( $record->name ) . '</li>';
			$body .= '<li><strong>' . esc_html__( 'Email:', 'trainer-access-gate' ) . '</strong> ' . esc_html( $record->email ) . '</li>';
			$body .= '<li><strong>' . esc_html__( 'Signed up:', 'trainer-access-gate' ) . '</strong> ' . esc_html( $record->created_at ) . '</li>';
			$body .= '<li><strong>' . esc_html__( 'IP:', 'trainer-access-gate' ) . '</strong> ' . esc_html( $record->signup_ip ) . '</li>';
			$body .= '<li><strong>' . esc_html__( 'Agreement version:', 'trainer-access-gate' ) . '</strong> ' . esc_html( $record->agreement_version ) . '</li>';
			$body .= '</ul>';
			$body .= '<p>' . esc_html__( 'This is informational only — no action is required, as there is no approval step.', 'trainer-access-gate' ) . '</p>';

			wp_mail( $to, $subject, $body, $this->mail_headers() );
		}

		/* ---------------------------------------------------------------------
		 * Shortcode + gate UI
		 * ------------------------------------------------------------------- */

		/**
		 * Register (but do not force-load) the small front-end stylesheet.
		 */
		public function register_assets() {
			// Inline style is printed by the shortcode when it renders the gate UI, to avoid
			// loading assets on every page. Nothing to enqueue up front.
		}

		/**
		 * The enclosing shortcode. Renders protected content only when access is granted.
		 *
		 * @param array       $atts    Shortcode attributes (unused).
		 * @param string|null $content Enclosed content.
		 * @return string
		 */
		public function shortcode_gate( $atts, $content = null ) {
			// Access granted (valid cookie, or token just processed this request)?
			if ( $this->access_granted && $this->record ) {
				// Count the visit on actual render of protected content.
				$this->count_visit( $this->record );
				return do_shortcode( (string) $content );
			}

			// Not granted — render the gate UI (form / thank-you / notice). Protected
			// content is never rendered or returned here (server-side gate).
			return $this->render_gate_ui();
		}

		/* ---------------------------------------------------------------------
		 * Page-level gate (whole page, builder-agnostic)
		 * ------------------------------------------------------------------- */

		/**
		 * Is the given post flagged to be gated as a whole page?
		 *
		 * @param int $post_id Post id.
		 * @return bool
		 */
		private function is_page_gated( $post_id ) {
			$gated = $post_id && get_post_meta( $post_id, self::META_GATED, true );
			/**
			 * Filter whether the current page is gated at the page level.
			 *
			 * @param bool $gated   Decision from post meta.
			 * @param int  $post_id Post id.
			 */
			return (bool) apply_filters( 'trainer_access_page_gated', (bool) $gated, $post_id );
		}

		/**
		 * If the current request is a page-level gated page and access is not granted,
		 * render the gate inside the theme chrome and stop — the builder (Elementor,
		 * Gutenberg, classic) never renders the protected layout.
		 */
		public function maybe_render_page_gate() {
			if ( is_admin() || ! is_singular() || is_feed() ) {
				return;
			}

			$post_id = get_queried_object_id();
			if ( ! $post_id || ! $this->is_page_gated( $post_id ) ) {
				return;
			}

			// Access granted (valid cookie or token just processed)? Let the page render as normal.
			if ( $this->access_granted && $this->record ) {
				$this->count_visit( $this->record );
				return;
			}

			// Denied: render the theme header, the gate UI, and the footer, then stop.
			// Token/cookie/signup were already handled at priority 1, so no headers issue here.
			status_header( 200 );
			nocache_headers();

			$opts        = $this->options();
			$hero        = isset( $opts['gate_hero'] ) ? trim( $opts['gate_hero'] ) : '';
			$min_height  = $this->sanitize_css_length( isset( $opts['gate_min_height'] ) ? $opts['gate_min_height'] : '', '70vh' );
			$top_padding = isset( $opts['gate_top_padding'] ) ? max( 0, (int) $opts['gate_top_padding'] ) : 0;

			get_header();

			// Optional full-width hero — gives a transparent/overlapping header bar a background.
			if ( '' !== $hero ) {
				echo '<div class="trainer-gate-hero">';
				echo do_shortcode( $hero ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- admin-provided template/shortcode.
				echo '</div>';
			}

			// Content area: min-height fills the page (footer drops to the bottom); top padding
			// clears an overlapping header when there is no hero.
			printf(
				'<div class="trainer-gate-page" style="min-height:%1$s;padding-top:%2$dpx;box-sizing:border-box;">',
				esc_attr( $min_height ),
				(int) $top_padding
			);
			echo '<div class="trainer-gate-page__inner" style="max-width:680px;margin:0 auto;padding:2em 1em;">';
			echo $this->render_gate_ui(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- internally escaped.
			echo '</div></div>';

			get_footer();
			exit;
		}

		/**
		 * Render the signup form, thank-you message, or an invalid-link notice.
		 *
		 * @return string
		 */
		private function render_gate_ui() {
			ob_start();
			echo '<div class="trainer-gate">';
			echo $this->inline_styles(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- static CSS.

			// Thank-you state after PRG redirect.
			if ( isset( $_GET[ self::SIGNUP_FLAG ] ) && 'thanks' === $_GET[ self::SIGNUP_FLAG ] ) {
				echo '<div class="trainer-gate__notice trainer-gate__notice--success">';
				echo wp_kses_post( wpautop( $this->opt( 'thankyou_text' ) ) );
				echo '</div>';
				echo '</div>';
				return ob_get_clean();
			}

			// Invalid / expired link notice.
			if ( 'invalid_link' === $this->notice ) {
				echo '<div class="trainer-gate__notice trainer-gate__notice--error">';
				echo esc_html__( 'That access link is invalid or has expired. Please sign up again below to receive a new one.', 'trainer-access-gate' );
				echo '</div>';
			}

			// General / field errors.
			if ( ! empty( $this->form_errors['general'] ) ) {
				echo '<div class="trainer-gate__notice trainer-gate__notice--error">';
				echo esc_html( $this->form_errors['general'] );
				echo '</div>';
			}

			$this->render_form();

			echo '</div>';
			return ob_get_clean();
		}

		/**
		 * Render the signup form.
		 */
		private function render_form() {
			$action = esc_url( remove_query_arg( array( self::TOKEN_QUERY, self::SIGNUP_FLAG ) ) );
			$name   = esc_attr( $this->form_values['name'] );
			$email  = esc_attr( $this->form_values['email'] );
			?>
			<form class="trainer-gate__form" method="post" action="<?php echo $action; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- pre-escaped. ?>">
				<?php wp_nonce_field( self::NONCE_ACTION, 'trainer_nonce' ); ?>

				<p class="trainer-gate__field">
					<label for="trainer_name"><?php esc_html_e( 'Name', 'trainer-access-gate' ); ?></label>
					<input type="text" id="trainer_name" name="trainer_name" value="<?php echo $name; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- esc_attr above. ?>" required />
					<?php if ( ! empty( $this->form_errors['name'] ) ) : ?>
						<span class="trainer-gate__error"><?php echo esc_html( $this->form_errors['name'] ); ?></span>
					<?php endif; ?>
				</p>

				<p class="trainer-gate__field">
					<label for="trainer_email"><?php esc_html_e( 'Email', 'trainer-access-gate' ); ?></label>
					<input type="email" id="trainer_email" name="trainer_email" value="<?php echo $email; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- esc_attr above. ?>" required />
					<?php if ( ! empty( $this->form_errors['email'] ) ) : ?>
						<span class="trainer-gate__error"><?php echo esc_html( $this->form_errors['email'] ); ?></span>
					<?php endif; ?>
				</p>

				<p class="trainer-gate__field trainer-gate__field--checkbox">
					<label>
						<input type="checkbox" name="trainer_agree" value="1" />
						<span><?php echo wp_kses_post( $this->opt( 'agreement_text' ) ); ?></span>
					</label>
					<?php if ( ! empty( $this->form_errors['agree'] ) ) : ?>
						<span class="trainer-gate__error"><?php echo esc_html( $this->form_errors['agree'] ); ?></span>
					<?php endif; ?>
				</p>

				<?php // Honeypot — visually hidden; must stay empty. ?>
				<div class="trainer-gate__hp" aria-hidden="true" style="position:absolute;left:-9999px;top:-9999px;">
					<label for="trainer_website"><?php esc_html_e( 'Leave this field blank', 'trainer-access-gate' ); ?></label>
					<input type="text" id="trainer_website" name="trainer_website" tabindex="-1" autocomplete="off" />
				</div>

				<p class="trainer-gate__submit">
					<button type="submit" name="trainer_access_submit" value="1"><?php esc_html_e( 'Get my access link', 'trainer-access-gate' ); ?></button>
				</p>
			</form>
			<?php
		}

		/**
		 * Tiny inline stylesheet for the gate UI.
		 *
		 * @return string
		 */
		private function inline_styles() {
			static $printed = false;
			if ( $printed ) {
				return '';
			}
			$printed = true;
			return '<style>
			.trainer-gate{max-width:520px;margin:1.5em auto;}
			.trainer-gate__field{margin:0 0 1em;}
			.trainer-gate__field label{display:block;font-weight:600;margin-bottom:.25em;}
			.trainer-gate__field input[type=text],.trainer-gate__field input[type=email]{width:100%;padding:.6em;box-sizing:border-box;}
			.trainer-gate__field--checkbox label{font-weight:400;display:flex;gap:.5em;align-items:flex-start;}
			.trainer-gate__field--checkbox input{margin-top:.25em;}
			.trainer-gate__error{display:block;color:#b32d2e;font-size:.9em;margin-top:.25em;}
			.trainer-gate__submit button{padding:.7em 1.4em;cursor:pointer;}
			.trainer-gate__notice{padding:1em;margin:0 0 1em;border-radius:4px;}
			.trainer-gate__notice--success{background:#edfaef;border:1px solid #46b450;}
			.trainer-gate__notice--error{background:#fbeaea;border:1px solid #b32d2e;}
			</style>';
		}

		/* ---------------------------------------------------------------------
		 * Admin: settings page
		 * ------------------------------------------------------------------- */

		/**
		 * Register the admin menu (settings + access log).
		 */
		public function register_admin_menu() {
			add_menu_page(
				__( 'Trainer Access', 'trainer-access-gate' ),
				__( 'Trainer Access', 'trainer-access-gate' ),
				'manage_options',
				'trainer-access',
				array( $this, 'render_log_page' ),
				'dashicons-shield',
				81
			);
			add_submenu_page(
				'trainer-access',
				__( 'Access Log', 'trainer-access-gate' ),
				__( 'Access Log', 'trainer-access-gate' ),
				'manage_options',
				'trainer-access',
				array( $this, 'render_log_page' )
			);
			add_submenu_page(
				'trainer-access',
				__( 'Settings', 'trainer-access-gate' ),
				__( 'Settings', 'trainer-access-gate' ),
				'manage_options',
				'trainer-access-settings',
				array( $this, 'render_settings_page' )
			);
		}

		/**
		 * Register settings, sections, and fields via the Settings API.
		 */
		public function register_settings() {
			register_setting(
				'trainer_access_group',
				self::OPTION_KEY,
				array(
					'sanitize_callback' => array( $this, 'sanitize_options' ),
				)
			);

			add_settings_section(
				'trainer_access_main',
				__( 'Trainer Access settings', 'trainer-access-gate' ),
				array( $this, 'settings_intro' ),
				'trainer-access-settings'
			);

			$fields = array(
				'notify_email'        => __( 'Notification recipient', 'trainer-access-gate' ),
				'from_name'           => __( 'From name', 'trainer-access-gate' ),
				'from_email'          => __( 'From address', 'trainer-access-gate' ),
				'agreement_text'      => __( 'Agreement text', 'trainer-access-gate' ),
				'thankyou_text'       => __( 'Thank-you message', 'trainer-access-gate' ),
				'cookie_days'         => __( 'Cookie duration (days)', 'trainer-access-gate' ),
				'link_days'           => __( 'Magic link lifetime', 'trainer-access-gate' ),
				'visit_mode'          => __( 'Visit counting mode', 'trainer-access-gate' ),
				'gate_hero'           => __( 'Whole-page gate: hero', 'trainer-access-gate' ),
				'gate_min_height'     => __( 'Whole-page gate: content height', 'trainer-access-gate' ),
				'gate_top_padding'    => __( 'Whole-page gate: top spacing', 'trainer-access-gate' ),
				'delete_on_uninstall' => __( 'Delete data on uninstall', 'trainer-access-gate' ),
			);

			foreach ( $fields as $key => $label ) {
				add_settings_field(
					$key,
					$label,
					array( $this, 'render_field' ),
					'trainer-access-settings',
					'trainer_access_main',
					array( 'key' => $key, 'label_for' => 'trainer_field_' . $key )
				);
			}
		}

		/**
		 * Settings section intro with honour-system + SMTP guidance.
		 */
		public function settings_intro() {
			echo '<div class="notice notice-info inline" style="margin:1em 0;padding:1em;">';
			echo '<p><strong>' . esc_html__( 'How this works:', 'trainer-access-gate' ) . '</strong> ';
			echo esc_html__( 'This is an honour-system gate, not a login. Visitors enter their name and email, agree to your terms, and receive a reusable link by email that unlocks the content and remembers their device. The real control is the recorded, email-verified agreement — once a file is downloaded it can still be shared.', 'trainer-access-gate' );
			echo '</p>';
			echo '<p><strong>' . esc_html__( 'SMTP is required:', 'trainer-access-gate' ) . '</strong> ';
			echo esc_html__( 'Access depends on email being delivered, so you must configure reliable email sending (for example the WP Mail SMTP plugin). The default PHP mail function is not reliable enough.', 'trainer-access-gate' );
			echo '</p>';
			echo '<p>' . esc_html__( 'Place the shortcode around the content you want to protect:', 'trainer-access-gate' );
			echo ' <code>[trainer_gate] ... [/trainer_gate]</code></p>';
			echo '<p>' . esc_html__( 'You store personal data (name, email, IP). Add a line to your privacy policy. The NZ Privacy Act 2020 applies to you as the operator.', 'trainer-access-gate' ) . '</p>';
			echo '</div>';
		}

		/**
		 * Render a single settings field.
		 *
		 * @param array $args Field args (expects 'key').
		 */
		public function render_field( $args ) {
			$key  = $args['key'];
			$opts = $this->options();
			$id   = 'trainer_field_' . $key;
			$name = self::OPTION_KEY . '[' . $key . ']';
			$val  = isset( $opts[ $key ] ) ? $opts[ $key ] : '';

			switch ( $key ) {
				case 'notify_email':
				case 'from_email':
					printf(
						'<input type="email" id="%1$s" name="%2$s" value="%3$s" class="regular-text" />',
						esc_attr( $id ),
						esc_attr( $name ),
						esc_attr( $val )
					);
					break;

				case 'from_name':
					printf(
						'<input type="text" id="%1$s" name="%2$s" value="%3$s" class="regular-text" />',
						esc_attr( $id ),
						esc_attr( $name ),
						esc_attr( $val )
					);
					break;

				case 'agreement_text':
					printf(
						'<textarea id="%1$s" name="%2$s" rows="4" class="large-text">%3$s</textarea>',
						esc_attr( $id ),
						esc_attr( $name ),
						esc_textarea( $val )
					);
					echo '<p class="description">' . esc_html__( 'Shown beside the agreement checkbox. Editing this bumps the stored agreement version so existing records keep the version they accepted.', 'trainer-access-gate' );
					echo ' ' . sprintf(
						/* translators: %s: current version number. */
						esc_html__( 'Current version: %s', 'trainer-access-gate' ),
						'<strong>' . esc_html( $opts['agreement_version'] ) . '</strong>'
					) . '</p>';
					break;

				case 'thankyou_text':
					printf(
						'<textarea id="%1$s" name="%2$s" rows="3" class="large-text">%3$s</textarea>',
						esc_attr( $id ),
						esc_attr( $name ),
						esc_textarea( $val )
					);
					echo '<p class="description">' . esc_html__( 'Shown after signup. Should mention checking the spam folder.', 'trainer-access-gate' ) . '</p>';
					break;

				case 'cookie_days':
					printf(
						'<input type="number" min="1" id="%1$s" name="%2$s" value="%3$s" class="small-text" /> %4$s',
						esc_attr( $id ),
						esc_attr( $name ),
						esc_attr( $val ),
						esc_html__( 'days', 'trainer-access-gate' )
					);
					break;

				case 'link_days':
					$mode_name = self::OPTION_KEY . '[link_days_mode]';
					$is_indef  = ( 'indefinite' === $val );
					$num       = $is_indef ? '365' : esc_attr( $val );
					echo '<label><input type="radio" name="' . esc_attr( $mode_name ) . '" value="days" ' . checked( $is_indef, false, false ) . ' /> ';
					echo esc_html__( 'Expires after', 'trainer-access-gate' ) . ' ';
					printf(
						'<input type="number" min="1" id="%1$s" name="%2$s" value="%3$s" class="small-text" /> %4$s</label><br/>',
						esc_attr( $id ),
						esc_attr( $name ),
						esc_attr( $num ),
						esc_html__( 'days', 'trainer-access-gate' )
					);
					echo '<label><input type="radio" name="' . esc_attr( $mode_name ) . '" value="indefinite" ' . checked( $is_indef, true, false ) . ' /> ';
					echo esc_html__( 'Never expires (indefinite)', 'trainer-access-gate' ) . '</label>';
					break;

				case 'gate_hero':
					printf(
						'<textarea id="%1$s" name="%2$s" rows="3" class="large-text code">%3$s</textarea>',
						esc_attr( $id ),
						esc_attr( $name ),
						esc_textarea( $val )
					);
					echo '<p class="description">' . esc_html__( 'Optional. Shown full-width above the access form when an entire page is gated (the "Gate this entire page" tickbox). Paste an Elementor template shortcode here to show your hero so a transparent/overlapping header bar has a background — for example:', 'trainer-access-gate' );
					echo ' <code>[elementor-template id="123"]</code>. ';
					echo esc_html__( 'Plain HTML and other shortcodes also work. This does not affect the [trainer_gate] shortcode.', 'trainer-access-gate' ) . '</p>';
					break;

				case 'gate_min_height':
					printf(
						'<input type="text" id="%1$s" name="%2$s" value="%3$s" class="small-text" placeholder="70vh" />',
						esc_attr( $id ),
						esc_attr( $name ),
						esc_attr( $val )
					);
					echo '<p class="description">' . esc_html__( 'Minimum height of the gate content area for whole-page gating, so the page fills the screen and the footer drops to the bottom. Use a CSS length such as 70vh, 100vh, or 600px.', 'trainer-access-gate' ) . '</p>';
					break;

				case 'gate_top_padding':
					printf(
						'<input type="number" min="0" id="%1$s" name="%2$s" value="%3$s" class="small-text" /> %4$s',
						esc_attr( $id ),
						esc_attr( $name ),
						esc_attr( $val ),
						esc_html__( 'pixels', 'trainer-access-gate' )
					);
					echo '<p class="description">' . esc_html__( 'Space above the form for whole-page gating. Increase this if your Elementor (or theme) header bar overlaps the top of the form and you are not using a hero.', 'trainer-access-gate' ) . '</p>';
					break;

				case 'visit_mode':
					echo '<select id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '">';
					printf(
						'<option value="debounced" %s>%s</option>',
						selected( $val, 'debounced', false ),
						esc_html__( 'Debounced (count once per 30 minutes)', 'trainer-access-gate' )
					);
					printf(
						'<option value="every" %s>%s</option>',
						selected( $val, 'every', false ),
						esc_html__( 'Every view', 'trainer-access-gate' )
					);
					echo '</select>';
					break;

				case 'delete_on_uninstall':
					printf(
						'<label><input type="checkbox" id="%1$s" name="%2$s" value="1" %3$s /> %4$s</label>',
						esc_attr( $id ),
						esc_attr( $name ),
						checked( ! empty( $val ), true, false ),
						esc_html__( 'Permanently delete all access records and settings when the plugin is uninstalled.', 'trainer-access-gate' )
					);
					break;
			}
		}

		/**
		 * Sanitize + validate the options array, including agreement versioning.
		 *
		 * @param array $input Raw input.
		 * @return array
		 */
		public function sanitize_options( $input ) {
			$old   = $this->options();
			$clean = $old; // Start from current so untouched keys persist.

			$clean['notify_email'] = ( isset( $input['notify_email'] ) && is_email( $input['notify_email'] ) )
				? sanitize_email( $input['notify_email'] )
				: $old['notify_email'];

			$clean['from_email'] = ( isset( $input['from_email'] ) && is_email( $input['from_email'] ) )
				? sanitize_email( $input['from_email'] )
				: $old['from_email'];

			$clean['from_name'] = isset( $input['from_name'] )
				? sanitize_text_field( $input['from_name'] )
				: $old['from_name'];

			$clean['thankyou_text'] = isset( $input['thankyou_text'] )
				? wp_kses_post( $input['thankyou_text'] )
				: $old['thankyou_text'];

			// Agreement text + versioning: bump version when the text changes.
			$new_agreement = isset( $input['agreement_text'] ) ? wp_kses_post( $input['agreement_text'] ) : $old['agreement_text'];
			$clean['agreement_text'] = $new_agreement;
			if ( $new_agreement !== $old['agreement_text'] ) {
				$clean['agreement_version'] = (int) $old['agreement_version'] + 1;
			} else {
				$clean['agreement_version'] = (int) $old['agreement_version'];
			}

			$clean['cookie_days'] = isset( $input['cookie_days'] )
				? max( 1, (int) $input['cookie_days'] )
				: $old['cookie_days'];

			// Magic link lifetime: radio mode + number.
			$mode_key = 'link_days_mode';
			$link_mode = isset( $input[ $mode_key ] ) ? $input[ $mode_key ] : 'days';
			if ( 'indefinite' === $link_mode ) {
				$clean['link_days'] = 'indefinite';
			} else {
				$clean['link_days'] = isset( $input['link_days'] ) ? (string) max( 1, (int) $input['link_days'] ) : $old['link_days'];
			}

			$clean['visit_mode'] = ( isset( $input['visit_mode'] ) && in_array( $input['visit_mode'], array( 'debounced', 'every' ), true ) )
				? $input['visit_mode']
				: $old['visit_mode'];

			// Page-level gate layout.
			$clean['gate_hero'] = isset( $input['gate_hero'] )
				? wp_kses_post( $input['gate_hero'] )
				: $old['gate_hero'];

			$clean['gate_min_height'] = isset( $input['gate_min_height'] )
				? $this->sanitize_css_length( $input['gate_min_height'], '70vh' )
				: $old['gate_min_height'];

			$clean['gate_top_padding'] = isset( $input['gate_top_padding'] )
				? max( 0, (int) $input['gate_top_padding'] )
				: $old['gate_top_padding'];

			$clean['delete_on_uninstall'] = ! empty( $input['delete_on_uninstall'] ) ? 1 : 0;

			return $clean;
		}

		/**
		 * Render the settings page.
		 */
		public function render_settings_page() {
			if ( ! current_user_can( 'manage_options' ) ) {
				return;
			}
			?>
			<div class="wrap">
				<h1><?php esc_html_e( 'Trainer Access — Settings', 'trainer-access-gate' ); ?></h1>
				<form method="post" action="options.php">
					<?php
					settings_fields( 'trainer_access_group' );
					do_settings_sections( 'trainer-access-settings' );
					submit_button();
					?>
				</form>
			</div>
			<?php
		}

		/* ---------------------------------------------------------------------
		 * Admin: per-page "gate this whole page" meta box
		 * ------------------------------------------------------------------- */

		/**
		 * Register the gate meta box on public post types. Shows in the classic editor and in
		 * the Gutenberg sidebar; for Elementor pages, set it from the standard WordPress edit
		 * screen (Document settings) before/after designing.
		 */
		public function register_meta_box() {
			$types = get_post_types( array( 'public' => true ), 'names' );
			unset( $types['attachment'] );

			/**
			 * Filter which post types get the page-level gate meta box.
			 *
			 * @param array $types Post type names.
			 */
			$types = apply_filters( 'trainer_access_meta_box_post_types', $types );

			foreach ( $types as $type ) {
				add_meta_box(
					'trainer_access_gate',
					__( 'Trainer Access', 'trainer-access-gate' ),
					array( $this, 'render_meta_box' ),
					$type,
					'side',
					'default'
				);
			}
		}

		/**
		 * Render the gate meta box.
		 *
		 * @param WP_Post $post Post being edited.
		 */
		public function render_meta_box( $post ) {
			wp_nonce_field( 'trainer_access_save_meta', self::META_NONCE );
			$checked = get_post_meta( $post->ID, self::META_GATED, true );
			?>
			<p>
				<label>
					<input type="checkbox" name="trainer_access_gated" value="1" <?php checked( $checked, '1' ); ?> />
					<?php esc_html_e( 'Gate this entire page', 'trainer-access-gate' ); ?>
				</label>
			</p>
			<p class="description">
				<?php esc_html_e( 'Hides the whole page behind the access form until the visitor is verified. Works with any builder (Elementor, Gutenberg, classic). For gating only part of a page, use the [trainer_gate] shortcode instead.', 'trainer-access-gate' ); ?>
			</p>
			<?php
		}

		/**
		 * Save the gate meta box.
		 *
		 * @param int     $post_id Post id.
		 * @param WP_Post $post    Post object.
		 */
		public function save_meta_box( $post_id, $post ) {
			// Standard guards: nonce, autosave, capability.
			if ( ! isset( $_POST[ self::META_NONCE ] )
				|| ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST[ self::META_NONCE ] ) ), 'trainer_access_save_meta' ) ) {
				return;
			}
			if ( defined( 'DOING_AUTOSAVE' ) && DOING_AUTOSAVE ) {
				return;
			}
			if ( ! current_user_can( 'edit_post', $post_id ) ) {
				return;
			}

			if ( ! empty( $_POST['trainer_access_gated'] ) ) {
				update_post_meta( $post_id, self::META_GATED, '1' );
			} else {
				delete_post_meta( $post_id, self::META_GATED );
			}
		}

		/* ---------------------------------------------------------------------
		 * Admin: access log (WP_List_Table) + CSV export + row actions
		 * ------------------------------------------------------------------- */

		/**
		 * Render the access log page.
		 */
		public function render_log_page() {
			if ( ! current_user_can( 'manage_options' ) ) {
				return;
			}

			trainer_access_load_list_table();

			$table = new Trainer_Access_List_Table( $this );
			$table->prepare_items();

			$export_url = wp_nonce_url(
				admin_url( 'admin-post.php?action=trainer_access_export&status=' . ( isset( $_REQUEST['status'] ) ? sanitize_key( $_REQUEST['status'] ) : 'all' ) ),
				'trainer_access_export'
			);
			?>
			<div class="wrap">
				<h1 class="wp-heading-inline"><?php esc_html_e( 'Trainer Access — Access Log', 'trainer-access-gate' ); ?></h1>
				<a href="<?php echo esc_url( $export_url ); ?>" class="page-title-action"><?php esc_html_e( 'Export CSV', 'trainer-access-gate' ); ?></a>
				<hr class="wp-header-end" />

				<?php $this->render_admin_notices(); ?>

				<form method="get">
					<input type="hidden" name="page" value="trainer-access" />
					<?php
					$table->views();
					$table->display();
					?>
				</form>
			</div>
			<?php
		}

		/**
		 * Render transient admin notices passed back from row actions.
		 */
		private function render_admin_notices() {
			if ( empty( $_GET['tga_msg'] ) ) {
				return;
			}
			$map = array(
				'resent'  => __( 'Access link re-sent.', 'trainer-access-gate' ),
				'deleted' => __( 'Record deleted.', 'trainer-access-gate' ),
				'revoked' => __( 'Access revoked. The visitor\'s link and cookies will no longer work; their history is kept.', 'trainer-access-gate' ),
				'error'   => __( 'Action could not be completed.', 'trainer-access-gate' ),
			);
			$key = sanitize_key( wp_unslash( $_GET['tga_msg'] ) );
			if ( isset( $map[ $key ] ) ) {
				$class = ( 'error' === $key ) ? 'notice-error' : 'notice-success';
				echo '<div class="notice ' . esc_attr( $class ) . ' is-dismissible"><p>' . esc_html( $map[ $key ] ) . '</p></div>';
			}
		}

		/**
		 * Handle per-row actions: resend, delete, revoke.
		 */
		public function handle_row_action() {
			if ( ! current_user_can( 'manage_options' ) ) {
				wp_die( esc_html__( 'You do not have permission to do that.', 'trainer-access-gate' ) );
			}

			$id  = isset( $_GET['record'] ) ? (int) $_GET['record'] : 0;
			$do  = isset( $_GET['do'] ) ? sanitize_key( wp_unslash( $_GET['do'] ) ) : '';

			check_admin_referer( 'trainer_access_row_' . $do . '_' . $id );

			$record = $id ? $this->get_record_by_id( $id ) : null;
			$msg    = 'error';

			if ( $record ) {
				global $wpdb;
				switch ( $do ) {
					case 'resend':
						$raw_token = $this->mint_token_for( $record->id );
						$record    = $this->get_record_by_id( $id );
						$this->send_visitor_email( $record, $raw_token );
						$msg = 'resent';
						break;

					case 'delete':
						$wpdb->delete( self::table_name(), array( 'id' => $id ), array( '%d' ) );
						$msg = 'deleted';
						break;

					case 'revoke':
						// Rotate the token hash to a random value the visitor can never reproduce,
						// invalidating their magic link and cookies while keeping the history.
						$wpdb->update(
							self::table_name(),
							array( 'token_hash' => $this->hash_token( $this->generate_token() ) ),
							array( 'id' => $id ),
							array( '%s' ),
							array( '%d' )
						);
						$msg = 'revoked';
						break;
				}
			}

			$redirect = add_query_arg(
				array(
					'page'    => 'trainer-access',
					'tga_msg' => $msg,
				),
				admin_url( 'admin.php' )
			);
			wp_safe_redirect( $redirect );
			exit;
		}

		/**
		 * Handle CSV export of (optionally filtered) records.
		 */
		public function handle_csv_export() {
			if ( ! current_user_can( 'manage_options' ) ) {
				wp_die( esc_html__( 'You do not have permission to do that.', 'trainer-access-gate' ) );
			}
			check_admin_referer( 'trainer_access_export' );

			$status = isset( $_GET['status'] ) ? sanitize_key( wp_unslash( $_GET['status'] ) ) : 'all';

			global $wpdb;
			$table = self::table_name();
			if ( in_array( $status, array( 'verified', 'unverified' ), true ) ) {
				$rows = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} WHERE status = %s ORDER BY id DESC", $status ) );
			} else {
				$rows = $wpdb->get_results( "SELECT * FROM {$table} ORDER BY id DESC" ); // phpcs:ignore WordPress.DB.PreparedSQL
			}

			nocache_headers();
			header( 'Content-Type: text/csv; charset=utf-8' );
			header( 'Content-Disposition: attachment; filename=trainer-access-' . gmdate( 'Ymd-His' ) . '.csv' );

			$out = fopen( 'php://output', 'w' );
			fputcsv(
				$out,
				array( 'ID', 'Name', 'Email', 'Status', 'Agreement version', 'Signed up', 'Verified', 'Last visited', 'Visits', 'Signup IP', 'Last IP' )
			);
			foreach ( $rows as $r ) {
				fputcsv(
					$out,
					array(
						$r->id,
						$r->name,
						$r->email,
						$r->status,
						$r->agreement_version,
						$r->created_at,
						$r->verified_at,
						$r->last_visited_at,
						$r->visit_count,
						$r->signup_ip,
						$r->last_ip,
					)
				);
			}
			fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
			exit;
		}

		/**
		 * Build a nonced URL for a row action (used by the list table).
		 *
		 * @param string $do Action key.
		 * @param int    $id Record id.
		 * @return string
		 */
		public function row_action_url( $do, $id ) {
			return wp_nonce_url(
				admin_url( 'admin-post.php?action=trainer_access_row_action&do=' . rawurlencode( $do ) . '&record=' . (int) $id ),
				'trainer_access_row_' . $do . '_' . $id
			);
		}
	}

endif;

/* -------------------------------------------------------------------------
 * Admin list table for the access log.
 * ---------------------------------------------------------------------- */

/**
 * Lazily load WP_List_Table and define our subclass. The parent class is admin-only and
 * loaded on demand, so the subclass cannot be declared at plugin-load time — we declare it
 * the first time an admin screen needs it.
 */
function trainer_access_load_list_table() {
	if ( ! class_exists( 'WP_List_Table' ) ) {
		require_once ABSPATH . 'wp-admin/includes/class-wp-list-table.php';
	}

	if ( class_exists( 'Trainer_Access_List_Table' ) ) {
		return;
	}

	/**
	 * Access log list table.
	 */
	class Trainer_Access_List_Table extends WP_List_Table {

		/**
		 * Plugin instance (for row action URLs).
		 *
		 * @var Trainer_Access_Gate
		 */
		private $plugin;

		/**
		 * Constructor.
		 *
		 * @param Trainer_Access_Gate $plugin Plugin instance.
		 */
		public function __construct( $plugin ) {
			$this->plugin = $plugin;
			parent::__construct(
				array(
					'singular' => 'record',
					'plural'   => 'records',
					'ajax'     => false,
				)
			);
		}

		/**
		 * Columns.
		 *
		 * @return array
		 */
		public function get_columns() {
			return array(
				'name'            => __( 'Name', 'trainer-access-gate' ),
				'email'           => __( 'Email', 'trainer-access-gate' ),
				'status'          => __( 'Status', 'trainer-access-gate' ),
				'created_at'      => __( 'Signed up', 'trainer-access-gate' ),
				'verified_at'     => __( 'Verified', 'trainer-access-gate' ),
				'last_visited_at' => __( 'Last visited', 'trainer-access-gate' ),
				'visit_count'     => __( 'Visits', 'trainer-access-gate' ),
				'signup_ip'       => __( 'Signup IP', 'trainer-access-gate' ),
			);
		}

		/**
		 * Sortable columns.
		 *
		 * @return array
		 */
		public function get_sortable_columns() {
			return array(
				'last_visited_at' => array( 'last_visited_at', true ),
				'visit_count'     => array( 'visit_count', false ),
				'created_at'      => array( 'created_at', false ),
				'name'            => array( 'name', false ),
				'email'           => array( 'email', false ),
				'status'          => array( 'status', false ),
			);
		}

		/**
		 * Status filter views.
		 *
		 * @return array
		 */
		public function get_views() {
			global $wpdb;
			$table   = Trainer_Access_Gate::table_name();
			$counts  = $wpdb->get_results( "SELECT status, COUNT(*) AS n FROM {$table} GROUP BY status", OBJECT_K ); // phpcs:ignore WordPress.DB.PreparedSQL
			$total   = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table}" ); // phpcs:ignore WordPress.DB.PreparedSQL
			$current = isset( $_REQUEST['status'] ) ? sanitize_key( $_REQUEST['status'] ) : 'all';

			$base = remove_query_arg( array( 'status', 'paged' ) );

			$make = function ( $key, $label, $count ) use ( $base, $current ) {
				$url   = ( 'all' === $key ) ? remove_query_arg( 'status', $base ) : add_query_arg( 'status', $key, $base );
				$class = ( $current === $key ) ? ' class="current"' : '';
				return sprintf(
					'<a href="%s"%s>%s <span class="count">(%d)</span></a>',
					esc_url( $url ),
					$class,
					esc_html( $label ),
					(int) $count
				);
			};

			return array(
				'all'        => $make( 'all', __( 'All', 'trainer-access-gate' ), $total ),
				'verified'   => $make( 'verified', __( 'Verified', 'trainer-access-gate' ), isset( $counts['verified'] ) ? $counts['verified']->n : 0 ),
				'unverified' => $make( 'unverified', __( 'Unverified', 'trainer-access-gate' ), isset( $counts['unverified'] ) ? $counts['unverified']->n : 0 ),
			);
		}

		/**
		 * Default column renderer.
		 *
		 * @param object $item        Row.
		 * @param string $column_name Column.
		 * @return string
		 */
		public function column_default( $item, $column_name ) {
			switch ( $column_name ) {
				case 'status':
					$label = ( 'verified' === $item->status )
						? __( 'Verified', 'trainer-access-gate' )
						: __( 'Unverified', 'trainer-access-gate' );
					return esc_html( $label );
				case 'created_at':
				case 'verified_at':
				case 'last_visited_at':
					return $item->$column_name ? esc_html( $item->$column_name ) : '&mdash;';
				case 'visit_count':
					return (int) $item->visit_count;
				case 'email':
				case 'signup_ip':
					return esc_html( $item->$column_name );
				default:
					return esc_html( isset( $item->$column_name ) ? $item->$column_name : '' );
			}
		}

		/**
		 * Name column with row actions.
		 *
		 * @param object $item Row.
		 * @return string
		 */
		public function column_name( $item ) {
			$actions = array(
				'resend' => sprintf(
					'<a href="%s">%s</a>',
					esc_url( $this->plugin->row_action_url( 'resend', $item->id ) ),
					esc_html__( 'Resend link', 'trainer-access-gate' )
				),
				'revoke' => sprintf(
					'<a href="%s" onclick="return confirm(\'%s\');">%s</a>',
					esc_url( $this->plugin->row_action_url( 'revoke', $item->id ) ),
					esc_js( __( 'Revoke access for this person? Their link and cookies stop working; history is kept.', 'trainer-access-gate' ) ),
					esc_html__( 'Revoke', 'trainer-access-gate' )
				),
				'delete' => sprintf(
					'<a href="%s" class="submitdelete" onclick="return confirm(\'%s\');">%s</a>',
					esc_url( $this->plugin->row_action_url( 'delete', $item->id ) ),
					esc_js( __( 'Delete this record permanently? They will lose access.', 'trainer-access-gate' ) ),
					esc_html__( 'Delete', 'trainer-access-gate' )
				),
			);
			return sprintf( '%1$s %2$s', '<strong>' . esc_html( $item->name ) . '</strong>', $this->row_actions( $actions ) );
		}

		/**
		 * Prepare items: query, filter, sort, paginate.
		 */
		public function prepare_items() {
			global $wpdb;
			$table = Trainer_Access_Gate::table_name();

			$this->_column_headers = array( $this->get_columns(), array(), $this->get_sortable_columns() );

			$per_page = 20;
			$paged    = max( 1, (int) $this->get_pagenum() );
			$offset   = ( $paged - 1 ) * $per_page;

			// Filtering.
			$status = isset( $_REQUEST['status'] ) ? sanitize_key( $_REQUEST['status'] ) : 'all';
			$where  = '';
			$params = array();
			if ( in_array( $status, array( 'verified', 'unverified' ), true ) ) {
				$where    = ' WHERE status = %s';
				$params[] = $status;
			}

			// Sorting (whitelisted).
			$sortable     = array_keys( $this->get_sortable_columns() );
			$orderby_in   = isset( $_REQUEST['orderby'] ) ? sanitize_key( $_REQUEST['orderby'] ) : 'last_visited_at';
			$orderby      = in_array( $orderby_in, $sortable, true ) ? $orderby_in : 'last_visited_at';
			$order_in     = isset( $_REQUEST['order'] ) ? strtolower( sanitize_key( $_REQUEST['order'] ) ) : 'desc';
			$order        = ( 'asc' === $order_in ) ? 'ASC' : 'DESC';

			// Total.
			$count_sql = "SELECT COUNT(*) FROM {$table}{$where}";
			$total     = (int) ( $params
				? $wpdb->get_var( $wpdb->prepare( $count_sql, $params ) )
				: $wpdb->get_var( $count_sql ) ); // phpcs:ignore WordPress.DB.PreparedSQL

			// Page of rows. orderby/order are whitelisted above so safe to interpolate.
			$sql         = "SELECT * FROM {$table}{$where} ORDER BY {$orderby} {$order} LIMIT %d OFFSET %d";
			$query_args  = array_merge( $params, array( $per_page, $offset ) );
			$this->items = $wpdb->get_results( $wpdb->prepare( $sql, $query_args ) ); // phpcs:ignore WordPress.DB.PreparedSQL

			$this->set_pagination_args(
				array(
					'total_items' => $total,
					'per_page'    => $per_page,
					'total_pages' => (int) ceil( $total / $per_page ),
				)
			);
		}

		/**
		 * Empty-state message.
		 */
		public function no_items() {
			esc_html_e( 'No access records yet.', 'trainer-access-gate' );
		}
	}
}

/* -------------------------------------------------------------------------
 * Bootstrap.
 * ---------------------------------------------------------------------- */

register_activation_hook( __FILE__, array( 'Trainer_Access_Gate', 'activate' ) );
register_uninstall_hook( __FILE__, array( 'Trainer_Access_Gate', 'uninstall' ) );

add_action( 'plugins_loaded', array( 'Trainer_Access_Gate', 'instance' ) );
