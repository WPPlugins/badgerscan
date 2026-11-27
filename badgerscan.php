<?php
/**
 * Plugin Name:       BadgerScan
 * Plugin URI:        https://badgerscan.cyberbadger.ca/pro
 * Description:       Authenticated WordPress security scan: exact plugin, theme and core versions plus admin, configuration, and exposure checks, scored into a plain-English grade. Read-only. Connect a BadgerScan account for the combined outside-plus-inside grade, scan history, email alerts, and the specific CVEs.
 * Version:           0.5.29
 * Requires at least: 5.8
 * Requires PHP:      7.4
 * Author:            CyberBadger
 * Author URI:        https://cyberbadger.ca
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 *
 * TWO HARD RULES (the same as the endpoint agent):
 *   1. READ-ONLY ABOUT YOUR SITE. It only reads WordPress state. It never changes one of your settings,
 *      edits one of your files, or alters your content. Like any plugin it stores its OWN options
 *      (consent flag, connect key) and caches its last result; it removes them all on uninstall.
 *   2. FINDINGS, NOT CONTENT. It reports that a weakness exists, where, and how many (versions,
 *      counts, and flags). It never reads, stores, or transmits post content, user passwords, or PII.
 *
 * EXTERNAL SERVICE: when you run a scan, read-only findings are sent to the BadgerScan service at
 * badgerscan.cyberbadger.ca to compute your grade. A CONNECTED site additionally polls that service every
 * 15 minutes to ask whether the owner queued a re-scan from their dashboard (site address, plugin version
 * and connect key only). See readme.txt for the full data + privacy notice.
 */

if (!defined('ABSPATH')) {
    exit; // No direct access.
}

define('BADGERSCAN_PRO_VERSION', '0.5.29');

/**
 * Where to send findings. Override with define('BADGERSCAN_API', '...') in wp-config.php for dev. The connect
 * key travels to this address, so it must be https; plain http is accepted only for a local or private dev
 * host. Anything else falls back to the real service rather than sending the key in cleartext.
 */
function badgerscan_api_base() {
    $default = defined('BADGERSCAN_API') ? BADGERSCAN_API : 'https://badgerscan.cyberbadger.ca';
    $base = rtrim((string) apply_filters('badgerscan_api_base', $default), '/');
    $scheme = strtolower((string) wp_parse_url($base, PHP_URL_SCHEME));
    $host = (string) wp_parse_url($base, PHP_URL_HOST);
    if ($host !== '' && ($scheme === 'https' || ($scheme === 'http' && badgerscan_is_local_host($host)))) {
        return $base;
    }
    return 'https://badgerscan.cyberbadger.ca';
}

/** The CA bundle WordPress itself verifies against. */
function badgerscan_ca_bundle() {
    return ABSPATH . WPINC . '/certificates/ca-bundle.crt';
}

/**
 * Run $fn with every request to an address starting $prefix forced to verify TLS and follow no redirects,
 * and with the same address over plain http refused outright.
 *
 * Used for the two kinds of request this plugin cannot afford to have quietly weakened:
 *   - calls to the BadgerScan service, which carry the connect key. Another plugin's global
 *     add_filter('https_ssl_verify', '__return_false') would otherwise switch certificate checks off for
 *     them, and a 3xx would make WordPress re-send the key (header and body) to wherever Location points,
 *     including plain http and the site's own private network.
 *   - WordPress core's checksum download. Core retries over plain http when https fails, so an on-path
 *     attacker could reset TLS and then serve hashes that match a backdoored file.
 * A 3xx now comes back as an ordinary response, which the callers treat as an error.
 */
function badgerscan_strict_http($prefix, $fn) {
    $match = function ($url) use ($prefix) {
        return is_string($url) && stripos($url, $prefix) === 0;
    };
    $http = preg_replace('~^https://~i', 'http://', $prefix);
    $force_args = function ($args, $url) use ($match) {
        if ($match($url)) {
            $args['sslverify'] = true;
            $args['sslcertificates'] = badgerscan_ca_bundle();   // not a bundle another plugin swapped in
            $args['redirection'] = 0;
        }
        return $args;
    };
    // Some plugins switch verification off at the cURL level instead. Put it back for these URLs only.
    $force_curl = function ($handle, $args, $url) use ($match) {
        if ($match($url) && function_exists('curl_setopt')) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt -- inside WordPress's own http_api_curl hook, re-enabling certificate checks another plugin may have switched off; there is no WP API for this.
            curl_setopt($handle, CURLOPT_SSL_VERIFYPEER, true);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt -- as above.
            curl_setopt($handle, CURLOPT_SSL_VERIFYHOST, 2);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt -- as above: WordPress's own CA bundle, not one swapped in at this layer.
            curl_setopt($handle, CURLOPT_CAINFO, badgerscan_ca_bundle());
        }
    };
    $force_verify = function ($verify, $url = '') use ($match) {
        return ($match($url) && !$verify) ? badgerscan_ca_bundle() : $verify;
    };
    $refuse_http = function ($pre, $args, $url) use ($http, $prefix) {
        if ($http !== $prefix && is_string($url) && stripos($url, $http) === 0) {
            return new WP_Error('badgerscan_https_only', 'Refused a plain-http request to ' . $http);
        }
        return $pre;
    };
    add_filter('http_request_args', $force_args, PHP_INT_MAX, 2);
    add_filter('https_ssl_verify', $force_verify, PHP_INT_MAX, 2);
    add_filter('pre_http_request', $refuse_http, PHP_INT_MAX, 3);
    add_action('http_api_curl', $force_curl, PHP_INT_MAX, 3);
    try {
        return $fn();
    } finally {
        remove_filter('http_request_args', $force_args, PHP_INT_MAX);
        remove_filter('https_ssl_verify', $force_verify, PHP_INT_MAX);
        remove_filter('pre_http_request', $refuse_http, PHP_INT_MAX);
        remove_action('http_api_curl', $force_curl, PHP_INT_MAX);
    }
}

/** A request to the BadgerScan service: TLS verified, no redirects (see badgerscan_strict_http). */
function badgerscan_service_request($method, $path, $args) {
    $base = badgerscan_api_base();
    $url = $base . $path;
    $args['method'] = $method;
    $args['redirection'] = 0;
    if (stripos($url, 'https://') === 0) {
        $args['sslverify'] = true;
    }
    return badgerscan_strict_http($base . '/api/', function () use ($url, $args) {
        return wp_remote_request($url, $args);
    });
}

/**
 * Who may run scans and change the connection. On multisite, a site's scan reads network-wide state (every
 * installed plugin and theme, core files, wp-config flags, the web root, and on the main site every
 * sub-site's uploads), so it is for network admins only, never a single sub-site's administrator.
 */
function badgerscan_cap() {
    return (function_exists('is_multisite') && is_multisite()) ? 'manage_network_options' : 'manage_options';
}

/**
 * May the plugin contact the service on its own (daily scan, 15-minute poll)? Needs recorded consent and
 * automatic contact left on. On multisite the consent must have come from a network admin: before 0.5.29 a
 * sub-site administrator could give it, so sites set up that way stay paused until a network admin runs
 * a scan once.
 */
function badgerscan_auto_contact_allowed() {
    if (!get_option('badgerscan_consent') || !get_option('badgerscan_auto_daily', 1)) {
        return false;
    }
    if (function_exists('is_multisite') && is_multisite() && !get_option('badgerscan_consent_network')) {
        return false;
    }
    return true;
}

/** Clip text to $max characters (the service's own field limits), marking the cut. */
function badgerscan_clip($text, $max) {
    $text = (string) $text;
    if (strlen($text) <= $max) {   // bytes >= characters, so this is always within the limit
        return $text;
    }
    if (function_exists('mb_substr')) {
        return mb_substr($text, 0, $max - 1, 'UTF-8') . "\u{2026}";
    }
    return substr($text, 0, $max - 3) . '...';
}

// --------------------------------------------------------------------------- scheduled scan

// A 15-minute schedule for the rescan poll (the daily scan stays daily).
add_filter('cron_schedules', function ($schedules) {
    $schedules['badgerscan_15min'] = array('interval' => 900, 'display' => 'Every 15 minutes (BadgerScan)');
    return $schedules;
});

register_activation_hook(__FILE__, function () {
    if (!wp_next_scheduled('badgerscan_daily_scan')) {
        wp_schedule_event(time() + HOUR_IN_SECONDS, 'daily', 'badgerscan_daily_scan');
    }
    if (!wp_next_scheduled('badgerscan_poll_rescan')) {
        wp_schedule_event(time() + 300, 'badgerscan_15min', 'badgerscan_poll_rescan');
    }
});
register_deactivation_hook(__FILE__, function () {
    wp_clear_scheduled_hook('badgerscan_daily_scan');
    wp_clear_scheduled_hook('badgerscan_poll_rescan');
});

// Schedule the poll for already-active installs being UPDATED (the activation hook doesn't re-run on update),
// and run lightweight one-time migrations.
add_action('init', function () {
    // Self-heal the daily scan too, not just the poll: register_activation_hook fires once in the
    // activating site's context, so a network activation would otherwise never schedule it on sub-sites.
    if (!wp_next_scheduled('badgerscan_daily_scan')) {
        wp_schedule_event(time() + HOUR_IN_SECONDS, 'daily', 'badgerscan_daily_scan');
    }
    if (!wp_next_scheduled('badgerscan_poll_rescan') && get_option('badgerscan_connect_key', '')) {
        wp_schedule_event(time() + 300, 'badgerscan_15min', 'badgerscan_poll_rescan');
    }
    // One-time: move the connect key + consent OFF autoload so the bearer secret isn't preloaded into memory
    // on every front-end request (update_option can't change autoload on an option that already exists).
    // This used to call wp_set_option_autoload() for an atomic flip, but that function is WP 6.4+ while we
    // support 5.8, so the fallback needed a direct database write. delete+add is portable and needs neither.
    // The cost is a microsecond where the key is absent: harmless, because a scan in that window simply does
    // not attribute (no data loss), and the key is always recoverable from the account dashboard.
    if (get_option('badgerscan_db_ver') !== '2') {
        foreach (array('badgerscan_connect_key', 'badgerscan_consent') as $opt) {
            // Re-add with autoload off. update_option() cannot change autoload, and this delete+add pair is
            // the portable way to do it: it works on every version we support, unlike wp_set_option_autoload()
            // (WP 6.4+), and needs no direct database write. One-time, guarded by the value existing above.
            $val = get_option($opt);
            if ($val !== false) {
                delete_option($opt);
                add_option($opt, $val, '', false);   // boolean, not 'no': the string form is deprecated
            }
        }
        update_option('badgerscan_db_ver', '2', false);
    }
});

/**
 * Daily background scan. Runs for any site that has consented (by running a scan at least once) and has not
 * switched the daily scan off. An account is NOT required: this is built-in functionality, not a Pro
 * feature. A connected site additionally gets the fresh result on its dashboard.
 */
add_action('badgerscan_daily_scan', function () {
    // Gated on CONSENT only, never on having an account. The daily scan is built-in functionality that
    // produces a local result any site can use, so restricting it to connected sites would be locking a
    // plugin feature (Guideline 5). Consent is a different matter and stays required, because the scan
    // contacts an external service (Guideline 7) -- and it must be WITHDRAWABLE, which is what the
    // badgerscan_auto_daily option is: an off switch on the settings screen. Default on once consented.
    if (!badgerscan_auto_contact_allowed()) {
        return;
    }
    badgerscan_run_scan();   // the service keeps the result; nothing local reads it back
});

/**
 * Rescan poll (Pro). Asks the BadgerScan service (OUTBOUND only, nothing is opened on this site) whether a
 * rescan was queued from the web dashboard. If so, runs one scan; the service then clears the request. Only
 * for connected sites that have consented and left automatic contact on, so it safely no-ops otherwise.
 */
add_action('badgerscan_poll_rescan', function () {
    $key = get_option('badgerscan_connect_key', '');
    // badgerscan_auto_daily governs ALL automatic contact, not just the daily scan: switching it off must
    // stop this 15-minute poll too, or the user would still be making ~96 requests a day after opting out.
    if (!$key || !badgerscan_auto_contact_allowed()) {
        return;
    }
    // add_query_arg() does not encode values, so encode them here: a home URL with & or # in it must not be
    // able to add or cut parameters.
    $query = '?url=' . rawurlencode(home_url()) . '&v=' . rawurlencode(BADGERSCAN_PRO_VERSION);
    $resp = badgerscan_service_request('GET', '/api/scan/wordpress/pending' . $query, array(
        'timeout' => 10,
        'limit_response_size' => 16 * 1024,   // the body is a tiny {"rescan":bool}; cap it hard regardless
        'headers' => array('X-Connect-Key' => $key),   // in a header, never the URL (stays out of access logs)
    ));
    if (is_wp_error($resp) || (int) wp_remote_retrieve_response_code($resp) !== 200) {
        return;
    }
    $data = json_decode(wp_remote_retrieve_body($resp), true, 8);
    if (is_array($data) && !empty($data['rescan'])) {
        // At most one queued re-scan per half hour, whatever the service says: a compromised or buggy service
        // must not be able to make every connected site run a full scan every 15 minutes. The request stays
        // queued on the dashboard, so a skipped one simply runs at a later poll.
        $last = (int) get_option('badgerscan_last_queued_scan', 0);
        if ($last > 0 && time() - $last < 30 * MINUTE_IN_SECONDS) {
            return;
        }
        update_option('badgerscan_last_queued_scan', time(), false);
        badgerscan_run_scan(true);   // a rescan: only this clears the queued flag server-side
    }
});

// --------------------------------------------------------------------------- admin menu

add_action('admin_menu', function () {
    // Keep the hook suffix WordPress actually assigns, rather than assuming what it will be. The styles
    // below are enqueued against it, and a guessed name that turned out wrong would silently leave the
    // page unstyled.
    $GLOBALS['badgerscan_page_hook'] = add_menu_page(
        'BadgerScan', 'BadgerScan', badgerscan_cap(), 'badgerscan',
        'badgerscan_render_page', 'dashicons-shield', 81
    );
});

// --------------------------------------------------------------------------- admin styles

/** The admin page's CSS. Kept in PHP (no .css file) because it is a single screen's worth, but delivered
 *  through wp_enqueue_style + wp_add_inline_style rather than a raw <style> tag, so WordPress controls
 *  when and whether it loads. Registered with src=false: a handle that exists only to carry inline CSS. */
function badgerscan_admin_css() {
    return '        #wpbody .bs-wrap { max-width: 780px; }
        .bs-head { display:flex; align-items:center; gap:10px; margin:8px 0 2px; }
        .bs-mark { font-size:26px; font-weight:800; letter-spacing:-.5px; line-height:1; }
        .bs-btn { display:inline-flex; align-items:center; gap:7px; background:#e8651e; color:#fff; border:0; border-radius:10px; padding:10px 20px; font-size:14px; font-weight:600; cursor:pointer; text-decoration:none; transition:background .15s, transform .15s; box-shadow:0 1px 2px rgba(16,24,40,.08); }
        .bs-btn:hover, .bs-btn:focus { background:#d2530f; color:#fff; transform:translateY(-1px); }
        .bs-card { background:#fff; border:1px solid #e3e6eb; border-radius:14px; padding:18px 22px; margin:14px 0; box-shadow:0 1px 3px rgba(16,24,40,.06); }
        .bs-hero { display:flex; align-items:center; gap:20px; position:relative; overflow:hidden; }
        .bs-hero::before { content:""; position:absolute; top:-70px; right:-50px; width:240px; height:170px; background:radial-gradient(closest-side, rgba(232,101,30,.13), transparent); pointer-events:none; }
        .bs-grade { width:76px; height:76px; border-radius:18px; display:flex; align-items:center; justify-content:center; font-size:34px; font-weight:800; flex:none; }
        .bs-eyebrow { font-size:12px; text-transform:uppercase; letter-spacing:.06em; color:#8a93a3; font-weight:700; }
        .bs-pill { display:inline-flex; align-items:center; gap:6px; border:1px solid #e3e6eb; background:#fff; border-radius:999px; padding:5px 12px; font-size:12px; font-weight:600; color:#50596b; }
        .bs-pill .bs-dot { width:7px; height:7px; border-radius:50%; background:#e8651e; }
        .bs-gpill { display:inline-flex; align-items:center; justify-content:center; min-width:30px; height:28px; padding:0 9px; border-radius:9px; font-weight:800; font-size:14px; }
        .bs-sev { display:inline-flex; align-items:center; border-radius:999px; padding:2px 8px; font-size:10px; font-weight:800; text-transform:uppercase; letter-spacing:.04em; }
        .bs-fi { display:flex; gap:10px; align-items:flex-start; margin:0; padding:10px 0; border-top:1px solid #f0f0f1; }
        .bs-fi:first-child { border-top:0; }
        .bs-glyph { width:22px; height:22px; border-radius:7px; flex:none; display:flex; align-items:center; justify-content:center; font-size:13px; font-weight:800; margin-top:1px; }
        /* Grade ramp: mirrors the canonical web tokens in frontend/app/globals.css (--grade-*). Keep in sync. */
        .bs-g-A{color:#15803d}.bs-g-B{color:#4d7c0f}.bs-g-C{color:#b45309}.bs-g-D{color:#c2410c}.bs-g-F{color:#b91c1c}
        .bs-gb-A{background:#dcfce7;color:#15803d}.bs-gb-B{background:#ecfccb;color:#4d7c0f}.bs-gb-C{background:#fef3c7;color:#b45309}.bs-gb-D{background:#ffedd5;color:#c2410c}.bs-gb-F{background:#fee2e2;color:#b91c1c}
        .bs-sev-critical,.bs-sev-high{background:#fee2e2;color:#b91c1c}.bs-sev-medium{background:#fef3c7;color:#b45309}.bs-sev-low{background:#eef1f5;color:#50596b}.bs-sev-info,.bs-sev-pass{background:#dcfce7;color:#15803d}
        @keyframes bs-pop { from { opacity:0; transform:translateY(6px); } to { opacity:1; transform:none; } }
        .bs-pop { animation: bs-pop .18s cubic-bezier(.22,1,.36,1) both; }
        .bs-wrap input[type=text] { border-radius:8px; }';
}

add_action('admin_enqueue_scripts', function ($hook) {
    // Only on our own screen: never add weight to the rest of wp-admin.
    $ours = isset($GLOBALS['badgerscan_page_hook']) ? $GLOBALS['badgerscan_page_hook'] : '';
    if (!$ours || $hook !== $ours) {
        return;
    }
    wp_register_style('badgerscan-admin', false, array(), BADGERSCAN_PRO_VERSION);
    wp_enqueue_style('badgerscan-admin');
    wp_add_inline_style('badgerscan-admin', badgerscan_admin_css());
});

// --------------------------------------------------------------------------- run-scan handler

add_action('admin_post_badgerscan_scan', function () {
    if (!current_user_can(badgerscan_cap())) {
        wp_die('You do not have permission to run a scan.', '', array('response' => 403));
    }
    check_admin_referer('badgerscan_scan');
    // Submitting this form (Run scan / Connect & save) IS the affirmative, informed consent: the button is
    // clearly labelled that it sends the read-only scan data to the service, with the full "what gets sent"
    // disclosure shown right above it. Record it (off autoload) so the daily Pro scan on a connected site is
    // covered by the same consent.
    update_option('badgerscan_consent', time(), false);
    if (function_exists('is_multisite') && is_multisite()) {
        update_option('badgerscan_consent_network', 1, false);   // given by a network admin (badgerscan_cap)
    }
    // The daily-scan preference rides on the same submit. Unticking it withdraws consent for recurring
    // transmission outright, rather than leaving a consent flag set with nothing acting on it.
    // ONLY the scan form renders the daily-scan checkbox, and an unticked checkbox is simply absent from
    // the POST. Without this marker the connect and disconnect forms (which post to this same action and
    // have no checkbox) would read as "unticked" and switch the daily scan off -- so connecting an account
    // would have disabled the automation it pays for. Gate on a field only that form emits.
    if (isset($_POST['badgerscan_prefs'])) {
        $auto_daily = isset($_POST['badgerscan_auto_daily']) ? 1 : 0;
        update_option('badgerscan_auto_daily', $auto_daily, false);
        // NB: consent is NOT deleted here. It is the record that they agreed to send a scan, which stays
        // true. badgerscan_auto_daily is the switch for RECURRING transmission, and it is the only thing
        // the daily scan and the poll consult -- so unticking stops both, and a later connect or disconnect
        // (which re-records consent) cannot silently restart them.
    }
    // Disconnect is just that — clear the key and return. It must NOT run a scan (a disconnect that triggers
    // a fresh scan is confusing and pointless).
    if (isset($_POST['badgerscan_disconnect'])) {
        delete_option('badgerscan_connect_key');
        wp_safe_redirect(admin_url('admin.php?page=badgerscan&disconnected=1'));
        exit;
    }
    $key = isset($_POST['connect_key']) ? sanitize_text_field(wp_unslash($_POST['connect_key'])) : '';
    // Persist a key only when one was actually entered; a blank/absent field must NOT silently wipe an
    // existing connection (it would stop the daily Pro scan).
    if ($key !== '') {
        update_option('badgerscan_connect_key', $key, false);   // a bearer secret: never preload it on every request
    }
    $result = badgerscan_run_scan();
    set_transient('badgerscan_result_' . get_current_user_id(), $result, 600);
    wp_safe_redirect(admin_url('admin.php?page=badgerscan&scanned=1'));
    exit;
});

/** Scalar-coerce a server-supplied field for safe display: anything that is not a string/number/bool (i.e.
 *  an array or object a hostile/buggy backend might send) becomes ''. Prevents strtolower/esc_html TypeErrors. */
function badgerscan_s($arr, $key) {
    return (is_array($arr) && isset($arr[$key]) && is_scalar($arr[$key])) ? (string) $arr[$key] : '';
}

/**
 * Is $host a loopback / private / non-public name? Used to decide when it's safe to retry a self-probe with
 * TLS verification OFF: on a real public host a cert failure is the signature of an active MITM and must NOT
 * be silenced, but loopback/private/dev installs legitimately run self-signed or private-CA certs. We treat a
 * host as "trusted-local" when it is an IPv4/IPv6 loopback or RFC1918/ULA/link-local address, or a bare/.local/
 * .test/.localhost-style hostname that can never have a publicly-trusted certificate.
 */
function badgerscan_is_local_host($host) {
    $host = strtolower(trim((string) $host, " \t\n\r\0\x0B[]"));
    if ($host === '' || $host === 'localhost') { return true; }
    // An IPv4-mapped IPv6 address (::ffff:8.8.8.8) is judged as the IPv4 address it carries; PHP otherwise
    // counts the whole ::ffff:0:0/96 block as reserved, which would make any public IPv4 look local.
    if (stripos($host, '::ffff:') === 0 && filter_var(substr($host, 7), FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $host = substr($host, 7);
    }
    // Numeric IP: reject anything that is a routable, public address.
    if (filter_var($host, FILTER_VALIDATE_IP)) {
        return !filter_var($host, FILTER_VALIDATE_IP,
            FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);
    }
    // Hostnames that can never carry a publicly-trusted cert (no dot = intranet single-label, or reserved TLDs).
    if (strpos($host, '.') === false) { return true; }
    foreach (array('.local', '.localhost', '.test', '.internal', '.lan', '.home', '.invalid') as $tld) {
        if (substr($host, -strlen($tld)) === $tld) { return true; }
    }
    return false;
}

/**
 * Harden the decoded scan response before we trust, store, or render ANY of it. The BadgerScan service is
 * treated as untrusted (a compromised, buggy, or MITM'd backend must never be able to crash wp-admin): this
 * rebuilds the structure with only the fields we display, coerces every one to a scalar string/int, drops
 * wrongly-typed elements, and CAPS counts so a hostile payload can't exhaust render time or memory. The
 * result is guaranteed well-typed, so the renderer can never hit a PHP TypeError on it.
 */
function badgerscan_sanitize_result($data) {
    if (!is_array($data)) {
        return array('error' => 'Unexpected response from the BadgerScan service');
    }
    $cats = (isset($data['categories']) && is_array($data['categories'])) ? $data['categories'] : array();
    $clean_cats = array();
    foreach (array_slice($cats, 0, 40) as $cat) {           // bound: at most 40 categories
        if (!is_array($cat)) { continue; }                  // a category that isn't an object is dropped
        $fids = (isset($cat['findings']) && is_array($cat['findings'])) ? $cat['findings'] : array();
        $clean_f = array();
        foreach (array_slice($fids, 0, 200) as $fi) {       // bound: at most 200 findings per category
            if (!is_array($fi)) { continue; }
            $clean_f[] = array(
                'title'       => badgerscan_s($fi, 'title'),
                'severity'    => badgerscan_s($fi, 'severity'),
                'status'      => badgerscan_s($fi, 'status'),
                'evidence'    => badgerscan_s($fi, 'evidence'),
                'remediation' => badgerscan_s($fi, 'remediation'),
            );
        }
        $clean_cats[] = array(
            'category' => badgerscan_s($cat, 'category'),
            'grade'    => badgerscan_s($cat, 'grade'),
            'score'    => (isset($cat['score']) && is_numeric($cat['score'])) ? intval($cat['score']) : 0,
            'findings' => $clean_f,
        );
    }
    return array(
        'overall_grade' => badgerscan_s($data, 'overall_grade'),
        'overall_score' => (isset($data['overall_score']) && is_numeric($data['overall_score'])) ? intval($data['overall_score']) : 0,
        'cve_matches'   => (isset($data['cve_matches']) && is_numeric($data['cve_matches'])) ? intval($data['cve_matches']) : 0,
        'pro'           => !empty($data['pro']),
        'attributed'    => !empty($data['attributed']),   // backend recognized the key + SAVED this scan
        'key_sent'      => !empty($data['key_sent']),
        // "combined" = the headline is the both-halves (inside + outside) grade that matches the dashboard;
        // "inside" = the inside-only grade (free, or a Pro scan whose outside half didn't finish in time).
        'grade_scope'   => (isset($data['grade_scope']) && $data['grade_scope'] === 'combined') ? 'combined' : 'inside',
        'at_site_cap'   => !empty($data['at_site_cap']),   // valid key, but this NEW site hit the plan's site limit
        // Per-site keys (service, Nov 2026): the key is real but issued for another site, or it is the old
        // account-wide key, which can no longer add a site. Either way the scan was not saved.
        'key_other_site' => !empty($data['key_for_other_site']),
        'legacy_new_site' => !empty($data['legacy_key_new_site']),
        'site_limit'    => (isset($data['site_limit']) && is_numeric($data['site_limit'])) ? intval($data['site_limit']) : 0,
        'account_email' => badgerscan_s($data, 'account_email'),   // which account it saved to
        'categories'    => $clean_cats,
    );
}

/** Collect findings, send them to the BadgerScan backend, return the scored result (or an error). */
function badgerscan_run_scan($is_rescan = false) {
    // A wp-cron scan must not half-finish on a short max_execution_time. Bounded, not unlimited: the scan
    // checks for updates, fetches WordPress.org's checksums, walks uploads for up to 25s and makes one 45s remote call, so 240s covers even a server whose outbound requests all time out and we never remove a host's execution cap
    // outright. Suppressed with @ so a hosting policy that disables the function is not fatal. Only the cron
    // path ignores a disconnect, where there is no user to disconnect; on the admin path an abandoned
    // request should be allowed to die.
    // BOTH sniffs fire on this one line and both codes must be named: Squiz flags the function, WordPress
    // flags the @. Naming only one leaves the other reported.
    // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged, WordPress.PHP.NoSilencedErrors.Discouraged -- bounded 240s cap for a wp-cron scan; @ because some hosts disable the function and that must not be fatal.
    @set_time_limit(240);
    if (function_exists('wp_doing_cron') && wp_doing_cron()) {
        ignore_user_abort(true);
    }
    list($findings, $core_version, $inventory) = badgerscan_collect_findings();
    $resp = badgerscan_service_request('POST', '/api/scan/wordpress', array(
        'timeout' => 45,   // the backend runs a same-time external scan too; leave generous headroom
        'limit_response_size' => 512 * 1024,   // never read more than 512KB from the service into memory
        'headers' => array('content-type' => 'application/json'),
        'body'    => wp_json_encode(array(
            'url'          => home_url(),
            'core_version' => $core_version,
            'plugin_version' => BADGERSCAN_PRO_VERSION,   // so the dashboard can flag an out-of-date install
            'connect_key'  => get_option('badgerscan_connect_key', '') ?: null,
            'rescan'       => $is_rescan ? true : false,   // only a portal-queued rescan clears the flag
            'findings'     => $findings,
            'inventory'    => $inventory,
        )),
    ));
    if (is_wp_error($resp)) {
        return array('error' => $resp->get_error_message(), 'sent' => count($findings));
    }
    $code = wp_remote_retrieve_response_code($resp);
    $body = wp_remote_retrieve_body($resp);
    if (strlen($body) > 512 * 1024) {   // belt-and-suspenders with limit_response_size; never decode a huge body
        return array('error' => 'Oversized response from the BadgerScan service', 'sent' => count($findings));
    }
    $data = json_decode($body, true, 64);   // explicit shallow depth cap (vs deeply-nested hostile JSON)
    if ($code !== 200 || !is_array($data)) {
        // detail is server-controlled: only trust it if it's a scalar, else fall back to the status code.
        $detail = (is_array($data) && !empty($data['detail']) && is_scalar($data['detail']))
            ? (string) $data['detail'] : ('HTTP ' . intval($code));
        return array('error' => $detail, 'sent' => count($findings));
    }
    $clean = badgerscan_sanitize_result($data);   // type-harden + bound BEFORE this is stored/rendered
    $clean['sent'] = count($findings);
    return $clean;
}

// --------------------------------------------------------------------------- the checks (read-only)

/**
 * Reconcile the core files on disk against the official WordPress.org checksums. Pure logic (no WordPress
 * calls) so it is directly unit-testable.
 *
 * A minor core update replaces ~25 files and briefly leaves the install a MIX of two releases (some files
 * still the reported version, some already the one being installed). A scan landing in that window would
 * otherwise cry "backdoor" on perfectly healthy files. So a file is treated as clean when it matches the
 * official hash of EITHER release; only files matching NEITHER are surfaced as modified. Trust is anchored
 * entirely in WP.org's hashes, which an attacker cannot forge; NEVER in local, attacker-writable state
 * such as a `.maintenance` file (any compromised install can drop one to silence this very check).
 *
 * @param array      $reported  rel-path => md5 map for the version WordPress reports it is running.
 * @param array|null $target    rel-path => md5 map for the pending-update target, or null if none/unknown.
 * @param string     $abspath   the install root (ABSPATH) to resolve each relative path under.
 * @return array{modified: string[], shifted: int, checked: int, complete: bool}  modified = matched no
 *         official release; shifted = matched the update target instead (benign mid-update); checked = files
 *         actually hashed; complete = every listed file was considered (false only past the safety bound).
 */
function badgerscan_reconcile_core($reported, $target, $abspath) {
    $modified = array();
    $shifted = 0;
    $checked = 0;
    $complete = true;
    foreach ($reported as $rel => $md5) {
        $rel = (string) $rel;
        // The keys come from the WP.org checksum API (a remote response): never let one escape the install
        // root via traversal or an absolute path before we hand it to md5_file().
        if ($rel === '' || $rel[0] === '/' || $rel[0] === '\\' || strpos($rel, '..') !== false || strpos($rel, ':') !== false) {
            continue;
        }
        if (strpos($rel, 'wp-content/') === 0) {   // themes/plugins/uploads legitimately differ
            continue;
        }
        $path = $abspath . $rel;
        if (!is_string($md5) || !file_exists($path)) {
            continue;   // a missing core file is not a backdoor
        }
        $checked++;
        // Only a regular file of sane size is hashed. A named pipe in place of a listed file (license.txt)
        // would block md5_file() for good, and a huge sparse file would eat the whole time budget; either
        // one in place of a core file is tampering in itself. The bound is far above any real core file
        // (WordPress 7.2's largest, the vips image worker, is 14 MB).
        // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- a vanished file is skipped, not fatal.
        if (!is_file($path) || @filesize($path) > 64 * 1024 * 1024) {
            $modified[] = $rel;
            if (count($modified) >= 25) {
                break;
            }
            continue;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_md5_file, WordPress.PHP.NoSilencedErrors.Discouraged -- hashing a core file to compare against WordPress.org's checksums; WP_Filesystem has no hash API and an unreadable file must be skipped, not fatal.
        $actual = @md5_file($path);
        if ($actual !== $md5) {
            // Mismatch against the reported version. Reconcile against the update target before flagging:
            // during an update this file may legitimately already be the release being installed.
            if (is_array($target) && isset($target[$rel]) && is_string($target[$rel]) && $actual === $target[$rel]) {
                $shifted++;             // matches a real WP.org release: benign in-flight update, not tampering
            } else {
                $modified[] = $rel;     // matches no official release we checked: genuinely suspicious
            }
        }
        // Stop early once there is a clear compromise signal. Otherwise hash the WHOLE list: a real core is
        // about 3,000 files, and the old 2,500 cap left ~300 of them (wp-admin/includes/plugin.php among
        // them) unchecked while still reporting a pass. The 20,000 bound is only a safety net, and hitting
        // it means the result is partial, never a pass.
        if (count($modified) >= 25) {
            break;
        }
        if ($checked >= 20000) {
            $complete = false;
            break;
        }
    }
    return array('modified' => $modified, 'shifted' => $shifted, 'checked' => $checked, 'complete' => $complete);
}

/**
 * Keep only well-formed checksum entries: a relative path of ordinary characters and a 32-hex md5. Anything
 * else (a NUL byte, a path with odd characters, a non-string hash) is dropped before it reaches the
 * filesystem. Returns null when nothing usable is left.
 */
function badgerscan_valid_checksums($sums) {
    if (!is_array($sums)) {
        return null;
    }
    $out = array();
    foreach ($sums as $rel => $md5) {
        $rel = (string) $rel;
        if (is_string($md5) && preg_match('~^[A-Za-z0-9._/-]{1,255}$~', $rel) && preg_match('~^[a-f0-9]{32}$~', $md5)) {
            $out[$rel] = $md5;
        }
    }
    return $out ? $out : null;
}

/**
 * WordPress.org's checksums for a core release, fetched through core's own get_core_checksums() but only
 * over verified https (core would otherwise fall back to plain http when https fails). Returns null when
 * they could not be fetched or none are published for this version (e.g. a nightly build).
 */
function badgerscan_core_checksums($version, $locale) {
    if (!function_exists('get_core_checksums') || !$version) {
        return null;
    }
    $sums = badgerscan_strict_http('https://api.wordpress.org/core/checksums/', function () use ($version, $locale) {
        return get_core_checksums($version, $locale);
    });
    return badgerscan_valid_checksums($sums);
}

/**
 * PHP files inside wp-admin and wp-includes that are NOT part of WordPress: a backdoor dropped next to core
 * files never shows up as a "modified" core file, because it is not on WordPress.org's list at all. Pure
 * filesystem logic (no WordPress calls) so it is unit-testable.
 *
 * @param string     $abspath   the install root (trailing slash).
 * @param array      $reported  rel-path => md5 for the running version.
 * @param array|null $target    rel-path => md5 for a pending update target (its new files are not extras).
 * @param float|null $deadline  microtime(true) value after which the walk stops (default: 20 s from now).
 * Only a STRONG match (request input fed to execution, an eval of an encoded blob) or an oversize file is
 * "malicious": WordPress's own code calls eval, shell_exec, gzinflate and friends (PclZip, getID3, Requests,
 * Text_Diff), so a leftover from an older release, or an editor backup such as file.php.bak, must not read
 * as a backdoor just for containing those names.
 *
 * @return array{files: string[], malicious: string[], unreadable: string[], complete: bool}
 */
function badgerscan_unknown_core_files($abspath, $reported, $target, $deadline = null) {
    $deadline = ($deadline === null) ? microtime(true) + 20 : $deadline;
    $files = array();
    $malicious = array();
    $unreadable = array();
    $complete = true;
    $seen = 0;
    foreach (array('wp-admin', 'wp-includes') as $dir) {
        if (!is_dir($abspath . $dir)) {
            continue;
        }
        try {
            $it = new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator($abspath . $dir, FilesystemIterator::SKIP_DOTS),
                RecursiveIteratorIterator::SELF_FIRST, RecursiveIteratorIterator::CATCH_GET_CHILD);
            foreach ($it as $file) {
                if (++$seen > 40000 || microtime(true) > $deadline) {   // every entry counts, directories included
                    $complete = false;
                    break 2;
                }
                $rel = str_replace('\\', '/', substr((string) $file, strlen($abspath)));
                if ($file->isDir()) {
                    if (!$file->isReadable() && !$file->isLink()) {   // CATCH_GET_CHILD would skip it silently
                        $complete = false;
                        if (count($unreadable) < 5) {
                            $unreadable[] = badgerscan_clip($rel, 160);
                        }
                    }
                    continue;
                }
                $name = $file->getFilename();
                if (!badgerscan_is_php_name($name) || !$file->isFile()) {
                    continue;
                }
                if (isset($reported[$rel]) || (is_array($target) && isset($target[$rel]))) {
                    continue;
                }
                // Every unknown file is checked (up to 500), not just the first 50 named, so a pile of decoys
                // cannot use up the bound before the real backdoor is read.
                $files[] = $rel;
                if (in_array(badgerscan_scan_file((string) $file), array('strong', 'oversize'), true)) {
                    $malicious[] = $rel;
                }
                if (count($files) >= 500) {
                    $complete = false;
                    break 2;
                }
            }
        } catch (\Throwable $e) {   // unreadable dir / open_basedir: best-effort
            $complete = false;
        }
    }
    return array('files' => $files, 'malicious' => $malicious, 'unreadable' => $unreadable, 'complete' => $complete);
}

/**
 * Count how many ACTIVE plugins are not set to update themselves. Pure logic (no WordPress calls) so it is
 * unit-testable: given the active plugin files, the installed-plugins map, the auto_update_plugins opt-in
 * list, and an optional resolver that reflects the effective state (the WP `auto_update_plugin` filter can
 * force auto-updates on beyond the stored opt-in, e.g. a managed host), it returns the count not auto-updating
 * and how many active plugins were considered. Informational only; the caller emits it with no grade weight.
 *
 * @param array         $active     active plugin files (e.g. "akismet/akismet.php").
 * @param array         $installed  get_plugins() result, keyed by plugin file (to skip stale active entries).
 * @param array         $auto_list  the auto_update_plugins option (files opted into auto-update).
 * @param callable|null $resolver   fn($file, $opted_in) => bool effective auto-update state; defaults to the
 *                                  raw opt-in when omitted (used by tests).
 * @return array{no_auto: int, counted: int}
 */
function badgerscan_count_no_auto_update($active, $installed, $auto_list, $resolver = null) {
    $no_auto = 0;
    $counted = 0;
    foreach ($active as $file) {
        if (!isset($installed[$file])) {
            continue;   // an active entry with no installed plugin (stale option): don't count it
        }
        $counted++;
        $enabled = in_array($file, $auto_list, true);
        if ($resolver) {
            $enabled = (bool) call_user_func($resolver, $file, $enabled);
        }
        if (!$enabled) {
            $no_auto++;
        }
    }
    return array('no_auto' => $no_auto, 'counted' => $counted);
}

/**
 * Name of an active plugin that REQUIRES XML-RPC, or null if none is installed.
 *
 * Jetpack and VaultPress speak XML-RPC to WordPress.com, so reporting "XML-RPC is enabled" as a weakness on
 * these sites would be advising the owner to break their own site. We can see the real plugin list from in
 * here, which the external scan can only guess at from the homepage, so this verdict is the authoritative
 * one. Matched on the exact plugin DIRECTORY so a sibling like jetpack-boost/ — which does not use XML-RPC —
 * is not swept in with it.
 *
 * @param array $active The get_option('active_plugins') value.
 * @return string|null  Display name of the dependent plugin, or null.
 */
function badgerscan_xmlrpc_consumer($active) {
    $needs = array('jetpack' => 'Jetpack', 'vaultpress' => 'VaultPress');
    foreach ((array) $active as $path) {
        $dir = strtolower((string) strtok((string) $path, '/'));
        if (isset($needs[$dir])) {
            return $needs[$dir];
        }
    }
    return null;
}

/**
 * DETECTION PATTERNS, NOT BEHAVIOUR. These are the function names this plugin SEARCHES FOR inside other
 * people's files to spot a PHP backdoor. BadgerScan never calls any of them: it has no eval, no
 * base64_decode, no shell access, and an automated scan of this plugin will find these names only here, as
 * strings in this list. They are deliberately kept plain and readable rather than split or encoded, because
 * disguising them to avoid a scanner would itself be obfuscation.
 *
 * The first list is names that are never anything else. The second is names that are also ordinary words
 * or common method names (a JavaScript regex's .exec(), console.assert(), "the file system (local)"), so
 * those only count in a position where PHP would actually call the function.
 */
function badgerscan_backdoor_signatures() {
    return array('eval', 'base64_decode', 'gzinflate', 'gzuncompress', 'gzdecode', 'str_rot13', 'shell_exec',
                 'passthru', 'proc_open', 'pcntl_exec', 'create_function', 'move_uploaded_file');
}
function badgerscan_backdoor_word_signatures() {
    return array('system', 'exec', 'assert', 'popen');
}

/**
 * The PHP source with its comments and its HTML (everything outside the PHP tags) removed, so
 * `eval /* anything * /(` reads as `eval(`. A small lexer that follows PHP's own rules for where a comment
 * can start: a file begins in HTML mode; strings, backtick commands, heredocs and nowdocs are kept verbatim,
 * including code embedded in "{$...}" with its own nested quotes; a // or # comment ends at the line end or
 * at ?>, which leaves PHP mode; #[ is an attribute on PHP 8 and a comment before it, as in the PHP running
 * this. Built on strcspn/strpos, so it runs in time linear in the file size and cannot hit a PCRE limit (a
 * regex version of this could be made quadratic by a single unclosed string).
 */
function badgerscan_strip_php_comments($code) {
    $code = (string) $code;
    $n = strlen($code);
    $i = 0;
    $out = '';
    $short = (bool) ini_get('short_open_tag');
    $close = -1;   // where the next closing tag is, found once and reused (searching per comment was quadratic)
    while ($i < $n) {
        // HTML mode: skip to the next open tag, recognised as this PHP recognises it: <?php followed by
        // whitespace or the end, <?=, or a bare <? only when short_open_tag is on.
        $p = strpos($code, '<?', $i);
        if ($p === false) {
            break;
        }
        if (strncasecmp(substr($code, $p, 5), '<?php', 5) === 0 && ($p + 5 >= $n || ctype_space($code[$p + 5]))) {
            $i = $p + 5;
        } elseif ($p + 2 < $n && $code[$p + 2] === '=') {
            $i = $p + 3;
        } elseif ($short) {
            $i = $p + 2;
        } else {
            $i = $p + 2;
            continue;   // still HTML
        }
        $out .= ' ';
        // PHP mode.
        while ($i < $n) {
            $j = $i + strcspn($code, "'\"`/#?<", $i);
            $out .= substr($code, $i, $j - $i);
            if ($j >= $n) {
                $i = $n;
                break;
            }
            $c = $code[$j];
            $next = ($j + 1 < $n) ? $code[$j + 1] : '';
            if ($c === "'" || $c === '"' || $c === '`') {
                $k = badgerscan_skip_string($code, $j, $n, 0);
                $out .= substr($code, $j, $k - $j);
                $i = $k;
            } elseif ($c === '/' && $next === '*') {
                $k = strpos($code, '*/', $j + 2);
                $i = ($k === false) ? $n : $k + 2;
                $out .= ' ';
            } elseif (($c === '/' && $next === '/') || ($c === '#' && !($next === '[' && PHP_VERSION_ID >= 80000))) {
                $e = $j + strcspn($code, "\r\n", $j);
                if ($close !== false && $close < $j) {
                    $close = strpos($code, '?>', $j);
                }
                $out .= ' ';
                if ($close !== false && $close < $e) {
                    $i = $close;   /* the closing tag ends PHP mode; the next pass handles it */
                } else {
                    $i = $e;
                }
            } elseif ($c === '?' && $next === '>') {
                $i = $j + 2;
                $out .= "\n";
                break;   // back to HTML mode
            } elseif ($c === '<' && substr($code, $j, 3) === '<<<' && ($k = badgerscan_skip_heredoc($code, $j, $n)) !== null) {
                $out .= substr($code, $j, $k - $j);
                $i = $k;
            } else {
                $out .= $c;
                $i = $j + 1;
            }
        }
    }
    return $out;
}

/**
 * The same as badgerscan_strip_php_comments(), from PHP's own tokenizer: exact by definition, so nothing a
 * file does can make the scan read it differently from PHP. It costs up to ~250 bytes of memory per byte of
 * source, so it is used only for files up to 64 KB (under 16 MB worst case), which covers real backdoors;
 * larger files go through the lexer. Returns null when the tokenizer is not available.
 */
function badgerscan_strip_with_tokens($code) {
    if (!function_exists('token_get_all') || strlen($code) > 64 * 1024) {
        return null;
    }
    // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- an unterminated comment in a scanned file must not raise a warning here.
    $tokens = @token_get_all($code);
    $drop = array(T_COMMENT, T_DOC_COMMENT, T_INLINE_HTML, T_OPEN_TAG, T_CLOSE_TAG);
    $out = '';
    foreach ($tokens as $t) {
        if (!is_array($t)) {
            $out .= $t;
        } elseif ($t[0] === T_OPEN_TAG_WITH_ECHO) {
            $out .= ' echo ';
        } elseif (in_array($t[0], $drop, true)) {
            $out .= ' ';
        } else {
            $out .= $t[1];
        }
    }
    return $out;
}

/**
 * Index just past the string, backtick command or embedded expression that starts at $i (a quote
 * character), or $n if it never closes. In "..." and `...`, code embedded as {$...} or ${...} is skipped
 * as code, so its own quotes ("{$a["x"]}") cannot end the string early. Nesting is bounded.
 */
function badgerscan_skip_string($code, $i, $n, $depth) {
    $q = $code[$i];
    $stop = ($q === "'") ? "'\\" : $q . '\\{$';
    $i++;
    while ($i < $n) {
        $i += strcspn($code, $stop, $i);
        if ($i >= $n) {
            return $n;
        }
        $c = $code[$i];
        if ($c === '\\') {
            $i += 2;
        } elseif ($c === $q) {
            return $i + 1;
        } elseif ($c === '{' && $i + 1 < $n && $code[$i + 1] === '$' && $depth < 8) {
            $i = badgerscan_skip_braces($code, $i + 1, $n, $depth + 1);
        } elseif ($c === '$' && $i + 1 < $n && $code[$i + 1] === '{' && $depth < 8) {
            $i = badgerscan_skip_braces($code, $i + 2, $n, $depth + 1);
        } else {
            $i++;
        }
    }
    return $n;
}

/** Index just past the "}" that closes an embedded expression whose "{" is just before $i. */
function badgerscan_skip_braces($code, $i, $n, $depth) {
    $level = 1;
    while ($i < $n) {
        $i += strcspn($code, "{}'\"`", $i);
        if ($i >= $n) {
            return $n;
        }
        $c = $code[$i];
        if ($c === '{') {
            $level++;
            $i++;
        } elseif ($c === '}') {
            $level--;
            $i++;
            if ($level === 0) {
                return $i;
            }
        } else {
            $i = badgerscan_skip_string($code, $i, $n, $depth);
        }
    }
    return $n;
}

/**
 * Index just past the heredoc or nowdoc that starts at $i ("<<<"), or null if this is not one. The closing
 * marker is the label at the start of a line after optional spaces or tabs (PHP 7.3+), not followed by
 * another identifier character.
 */
function badgerscan_skip_heredoc($code, $i, $n) {
    if (!preg_match('~\G<<<[ \t]*+(["\']?)([A-Za-z_\x80-\xff][A-Za-z0-9_\x80-\xff]*+)\1(?:\r\n|\r|\n)~', $code, $m, 0, $i)) {
        return null;
    }
    $label = $m[2];
    $len = strlen($label);
    $pos = $i + strlen($m[0]);
    while (($k = strpos($code, $label, $pos)) !== false) {
        $b = $k - 1;
        while ($b >= $pos && ($code[$b] === ' ' || $code[$b] === "\t")) {
            $b--;
        }
        $at_line_start = ($b < $pos) || $code[$b] === "\n" || $code[$b] === "\r";
        $after = ($k + $len < $n) ? $code[$k + $len] : '';
        if ($at_line_start && ($after === '' || !preg_match('~[A-Za-z0-9_\x80-\xff]~', $after))) {
            return $k + $len;
        }
        $pos = $k + 1;
    }
    return $n;
}

/**
 * How strongly does this PHP source look like a backdoor?
 *   'strong'  request input fed straight to code or command execution ($_POST['f']($_POST['a']),
 *             eval(base64_decode($_POST[...])), a backtick command built from $_GET), an eval of an
 *             encoded blob, base64_decode written backwards, or ${'_POST'}-style variable variables.
 *             No WordPress core file does any of this.
 *   'weak'    a call to a signature function. Normal in core and some plugins, abnormal in uploads.
 *   'error'   a pattern could not finish (PCRE backtrack or JIT limit). Treated as suspicious, never as
 *             clean: an 84-byte string used to make an earlier pattern fail and the file read as clean.
 *   'none'    nothing found.
 *
 * The patterns run on the source with its comments and HTML stripped (PHP's tokenizer up to 64 KB, the
 * lexer above that), so a comment of any length between a name and its "(" does not hide the call, and a
 * function named in a comment or in the page's HTML is not mistaken for a call. The strong patterns also
 * run on the raw source, and for the lexer the weak ones do too, as a safety net. Every pattern is
 * made of possessive, bounded pieces with plain whitespace gaps, so its cost stays linear in the file size
 * with or without the PCRE JIT.
 */
function badgerscan_backdoor_verdict($code) {
    $code = (string) $code;
    if (stripos($code, 'edoced_46esab') !== false) {
        return 'strong';
    }
    $stripped = badgerscan_strip_with_tokens($code);
    $exact = $stripped !== null;
    if (!$exact) {
        $stripped = badgerscan_strip_php_comments($code);
    }
    $vars = '(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)';
    $input = '(?:\$_' . $vars . '|\$GLOBALS\s*+\[\s*+[\'"]_' . $vars . '[\'"]\s*+\])';
    $index = '\[(?:[^\[\]]++|\[[^\[\]]*+\])*+\]';
    $chain = '(?:[\w\\\\]{1,64}+\s*+\(\s*+){0,8}+';   // a few nested calls: base64_decode(gzinflate(...
    $names = implode('|', badgerscan_backdoor_signatures());
    $words = implode('|', badgerscan_backdoor_word_signatures());
    $not_method = '(?<![\w$\\\\])(?<!->)(?<!::)\\\\?';
    $strong = array(
        // request input called as a function: $_POST['f']($_POST['a']), $GLOBALS['_GET']['f'](...)
        '~' . $input . '(?:\s*+' . $index . ')++\s*+\(~i',
        // execution whose argument is (a chain of calls on) request input: eval(base64_decode($_POST['x']))
        '~' . $not_method . '(?:' . $names . '|' . $words . ')\s*+\(\s*+' . $chain . '@?\s*+' . $input . '~i',
        // eval / assert of an encoded or compressed blob
        '~' . $not_method . '(?:eval|assert)\s*+\(\s*+' . $chain . '\\\\?(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin)\b~i',
        // a backtick shell command built from request input, within one line that is not a comment (core's
        // docblocks write `$_FILES` in backticks, markdown style, and a string may hold a lone backtick)
        '~^(?![ \t]*+(?:\*|//|#))[^\n`]*+`[^`$\n]*+(?:\$(?!_' . $vars . ')[^`$\n]*+)*+\$_' . $vars . '~m',
        // ${'_POST'}-style variable variables
        '~\$\{\s*+[\'"]_~',
    );
    $weak = array(
        '~' . $not_method . '(?:' . $names . ')\s*+\(~i',
        // the word-like names only where PHP would call them, not as a JS method or in prose
        '~(?:^[ \t]*+|(?:[;{}()=,@!?&|+\-*/%<\[]|[.:]\s|\b(?:echo|print|return|and|or|xor|else)\b)\s*+)\\\\?(?:' . $words . ')\s*+\(~im',
    );
    foreach (array('strong' => $strong, 'weak' => $weak) as $level => $patterns) {
        foreach ($patterns as $re) {
            // The weak patterns read the raw source too when the stripping was not exact (large files), as a
            // safety net against the lexer reading a crafted file differently from PHP.
            foreach (($level === 'strong' || !$exact) ? array($stripped, $code) : array($stripped) as $text) {
                $hit = preg_match($re, $text);
                if ($hit === false) {
                    return 'error';
                }
                if ($hit) {
                    return $level;
                }
            }
        }
    }
    return 'none';
}

/** Does this PHP source look like a backdoor at all (strong, weak, or a pattern that could not finish)? */
function badgerscan_looks_like_backdoor($code) {
    return badgerscan_backdoor_verdict($code) !== 'none';
}

/**
 * Server config that makes files executable.
 *
 * .htaccess ($kind 'htaccess'): a PHP handler mapping, a CGI/FastCGI handler unless ExecCGI is switched off
 * in the same file (AddHandler cgi-script .php plus Options -ExecCGI is the standard recipe for BLOCKING
 * scripts in uploads), ExecCGI switched on, or a php_value auto_prepend/append_file. A .phps source handler
 * and php_flag engine off do not count. Backslash-continued lines are joined first, as Apache does.
 *
 * .user.ini / php.ini ($kind 'ini'): judged by PHP's own INI parser, so line endings, quoting and the
 * none/off/null spellings mean exactly what they mean to PHP: any non-empty auto_prepend_file or
 * auto_append_file counts. A file PHP cannot parse is treated as suspicious rather than clean.
 */
function badgerscan_looks_like_exec_config($text, $kind = 'htaccess') {
    $text = (string) $text;
    if ($kind === 'ini') {
        // Both parser modes, because each alone can be fooled from inside WordPress: the normal mode expands
        // constants, and WordPress defines many that are empty or false (auto_prepend_file = WP_DEBUG reads
        // as "" here, while PHP's own .user.ini parse has no WordPress constants and prepends a file named
        // WP_DEBUG); the raw mode drops the quotes that make "none" a real file name. Flag the value if
        // either mode says it names a file.
        $harmless = array('', 'none', 'off', 'false', 'no', 'null');
        $found = false;
        foreach (array(INI_SCANNER_RAW, INI_SCANNER_NORMAL) as $mode) {
            // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- a malformed file must be judged, not warned about.
            $ini = @parse_ini_string($text, true, $mode);
            if (!is_array($ini)) {
                return true;
            }
            array_walk_recursive($ini, function ($value, $key) use (&$found, $mode, $harmless) {
                if (!in_array(strtolower((string) $key), array('auto_prepend_file', 'auto_append_file'), true)) {
                    return;
                }
                $v = trim((string) $value);
                if ($mode === INI_SCANNER_RAW ? !in_array(strtolower($v), $harmless, true) : $v !== '') {
                    $found = true;
                }
            });
        }
        return $found;
    }
    $text = str_replace("\r\n", "\n", $text);
    $text = preg_replace('~\\\n~', ' ', $text);
    if (!is_string($text)) {
        return true;   // could not be checked: fail closed
    }
    $ws = '[ \t\x0b\x0c]';   // what Apache counts as whitespace in a config line
    $always = array(
        '~^' . $ws . '*+(?:AddType|AddHandler|SetHandler|ForceType|Action)' . $ws . '[^\n]*(?:x-httpd[\w-]*php(?!-source)|lsphp|php\d*-(?:script|cgi|fcgi)|proxy:(?:unix|fcgi))~im',
        '~^' . $ws . '*+Options' . $ws . '[^\n]*(?:(?<![-\w])\+?ExecCGI|(?<![-\w])All\b)~im',
        '~^' . $ws . '*+php_(?:admin_)?value' . $ws . '++auto_(?:prepend|append)_file' . $ws . '++(?![\'"]?none[\'"]?' . $ws . '*+$)\S~im',
    );
    foreach ($always as $re) {
        if (preg_match($re, $text) !== 0) {
            return true;   // a match, or a pattern that could not finish
        }
    }
    $cgi = preg_match('~^' . $ws . '*+(?:AddHandler|SetHandler)' . $ws . '[^\n]*(?:fcgid-script|cgi-script)~im', $text);
    if ($cgi === 0) {
        return false;
    }
    if ($cgi === false) {
        return true;
    }
    // A CGI handler is the standard no-exec recipe only when Options -ExecCGI applies to the whole folder:
    // at the top level, not inside an <IfModule>, <Files> or other block that may never apply.
    $depth = 0;
    foreach (explode("\n", $text) as $line) {
        $line = trim($line, " \t\x0b\x0c");
        if (strpos($line, '</') === 0) {
            $depth = max(0, $depth - 1);
        } elseif (strpos($line, '<') === 0) {
            $depth++;
        } elseif ($depth === 0 && preg_match('~^Options' . $ws . '[^\n]*(?<![\w])-ExecCGI~i', $line)) {
            return false;
        }
    }
    return true;
}

/**
 * Is this a file name PHP could run? The executable extensions, plus a PHP extension in the MIDDLE of the
 * name (shell.php.jpg), which Apache's AddHandler still executes on many hosts.
 */
function badgerscan_is_php_name($name) {
    $name = strtolower((string) $name);
    return (bool) preg_match('~\.(?:php\d?|pht|phtm|phtml|phar|phps|inc)$~', $name)
        || (bool) preg_match('~\.(?:php\d?|pht|phtm|phtml|phar)\.~', $name);
}

/**
 * Read one file and classify it: 'strong' / 'weak' / 'error' (see badgerscan_backdoor_verdict), 'oversize'
 * (a PHP file over 4 MB, which no legitimate upload-folder or core-folder script needs, and which is too
 * big to check), 'unreadable', or 'clean'. Reads the WHOLE file: an earlier version read only the first
 * 16 KB, so padding pushed the payload past the check. Only regular files are opened; a FIFO named x.php
 * would otherwise block the scan forever.
 */
function badgerscan_scan_file($path) {
    if (!is_file($path)) {
        return 'unreadable';
    }
    // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- a vanished or unreadable file is skipped, not fatal.
    $size = @filesize($path);
    if ($size === false) {
        return 'unreadable';
    }
    if ($size > 4 * 1024 * 1024) {
        return 'oversize';
    }
    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents, WordPress.PHP.NoSilencedErrors.Discouraged -- a bounded (4 MB) read of a local file to look for backdoor code; WP_Filesystem has no length limit, and an unreadable file must be skipped, not fatal.
    $code = @file_get_contents($path, false, null, 0, 4 * 1024 * 1024);
    if (!is_string($code)) {
        return 'unreadable';
    }
    $verdict = badgerscan_backdoor_verdict($code);
    return $verdict === 'none' ? 'clean' : $verdict;
}

/**
 * Walk the uploads folder for anything that can execute. Pure filesystem logic (no WordPress calls) so it is
 * unit-testable.
 *
 *   suspicious  PHP files with backdoor code (or over 4 MB, or that could not be checked), and .htaccess /
 *               .user.ini / php.ini files that make files executable or prepend a script.
 *   other       PHP files with no known backdoor pattern. Not proof of anything, but uploads should only
 *               hold media, and an obfuscated backdoor can evade any pattern list.
 *   unreadable  folders the scan could not list. A folder the web server can enter but not list is a way
 *               to hide a backdoor that is still reachable by its exact path.
 *   complete    false when the walk stopped at its bound (entry count or time) or met an unreadable folder.
 *
 * index.php is read like any other file. Only a tiny one with no backdoor code counts as the harmless
 * "Silence is golden" stub that plugins drop to block directory listing; a webshell named index.php used
 * to be skipped unread.
 *
 * @param string $upath     the uploads base directory.
 * @param float  $deadline  microtime(true) value after which the walk stops.
 * @return array{suspicious: string[], other: int, other_names: string[], unreadable: string[], complete: bool}
 */
function badgerscan_scan_uploads($upath, $deadline) {
    $suspicious = array();
    $other = 0;
    $other_names = array();
    $unreadable = array();
    $complete = true;
    $base = rtrim($upath, '/\\');
    $rel_of = function ($path) use ($base) {
        return badgerscan_clip(ltrim(str_replace('\\', '/', substr((string) $path, strlen($base))), '/'), 160);
    };
    try {
        $it = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($base, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::SELF_FIRST, RecursiveIteratorIterator::CATCH_GET_CHILD);
        $seen = 0;
        foreach ($it as $file) {
            // Count directories as well as files, so a tree of empty folders cannot keep the walk going.
            if (++$seen > 60000 || microtime(true) > $deadline) {
                $complete = false;
                break;
            }
            if ($file->isDir()) {
                // CATCH_GET_CHILD would skip a folder it cannot list without a word. Say so instead.
                if (!$file->isReadable() && !$file->isLink()) {
                    $complete = false;
                    if (count($unreadable) < 5) {
                        $unreadable[] = $rel_of($file);
                    }
                }
                continue;
            }
            $name = $file->getFilename();
            $lname = strtolower($name);
            $is_config = in_array($lname, array('.htaccess', '.user.ini', 'php.ini'), true);
            if (!$is_config && !badgerscan_is_php_name($name)) {
                continue;
            }
            if (!$file->isFile()) {   // a FIFO, a socket, a device
                continue;
            }
            $rel = $rel_of($file);
            if ($is_config) {
                // Apache and PHP read the whole file, so this does too (up to 1 MB; a bigger config file in
                // uploads is itself suspicious).
                if ($file->getSize() > 1024 * 1024) {
                    $suspicious[] = $rel;
                    continue;
                }
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents, WordPress.PHP.NoSilencedErrors.Discouraged -- a bounded (1 MB) read of a server config file; unreadable must be skipped, not fatal.
                $text = @file_get_contents((string) $file, false, null, 0, 1024 * 1024);
                if (is_string($text) && badgerscan_looks_like_exec_config($text, $lname === '.htaccess' ? 'htaccess' : 'ini')) {
                    $suspicious[] = $rel;
                }
                continue;
            }
            $verdict = badgerscan_scan_file((string) $file);
            if (in_array($verdict, array('strong', 'weak', 'error', 'oversize'), true)) {
                $suspicious[] = $rel;
            } elseif ($lname === 'index.php' && $verdict === 'clean' && $file->getSize() <= 1024) {
                continue;   // a "Silence is golden" stub
            } else {
                $other++;
                if (count($other_names) < 5) {
                    $other_names[] = $rel;
                }
            }
            if (count($suspicious) >= 20) {
                $complete = false;
                break;
            }
        }
    } catch (\Throwable $e) {   // unreadable root / open_basedir: best-effort
        $complete = false;
    }
    return array('suspicious' => $suspicious, 'other' => $other, 'other_names' => $other_names,
                 'unreadable' => $unreadable, 'complete' => $complete);
}

/**
 * Inspect this WordPress install and return [findings[], core_version]. Every check is read-only and
 * data-minimized: it returns versions, counts, and flags, never content, usernames in bulk, or secrets.
 */
function badgerscan_collect_findings() {
    // BOTH of these are real dependencies on the CRON path. wp-cron.php loads wp-load.php only, never
    // wp-admin/includes, and every call below is function_exists()-guarded, so a missing require does not
    // fatal: the checks just silently stop running. Do not remove either without checking these by name.
    //   plugin.php -> get_plugins()
    //   update.php -> get_core_checksums() (core integrity), wp_is_auto_update_enabled_for_type()
    // (wp-admin/includes/theme.php is NOT needed: wp_get_themes() lives in wp-includes.)
    require_once ABSPATH . 'wp-admin/includes/plugin.php';
    require_once ABSPATH . 'wp-admin/includes/update.php';

    $f = array();
    // Clipped to the service's own limits here, so no single field (a long file path, an odd header) can
    // push a scan over them.
    $add = function ($category, $title, $severity, $status, $evidence = '', $remediation = '') use (&$f) {
        $title = badgerscan_clip($title, 200);
        $evidence = badgerscan_clip($evidence, 1000);
        $remediation = badgerscan_clip($remediation, 1000);
        $f[] = compact('category', 'title', 'severity', 'status', 'evidence', 'remediation');
    };

    // ---- Core & Updates ----
    $core_version = get_bloginfo('version');
    wp_version_check();   // no force: use WordPress's own refresh cadence rather than driving the updater
    $core = get_site_transient('update_core');
    $latest = null;
    if ($core && !empty($core->updates)) {
        foreach ($core->updates as $u) {
            if (isset($u->response) && $u->response === 'upgrade') {
                $latest = isset($u->current) ? $u->current : null;
                break;
            }
        }
    }
    if ($latest) {
        $add('Core & Updates', 'WordPress core is outdated', 'high', 'fail',
            "Running $core_version; $latest is available.",
            'Update WordPress core to the latest release as soon as you can.');
    } else {
        $add('Core & Updates', 'WordPress core is up to date', 'info', 'pass', "Version $core_version.");
    }

    // ---- Plugins ----
    wp_update_plugins();
    $plugins  = get_plugins();
    $active   = (array) get_option('active_plugins', array());
    $pupdates = get_site_transient('update_plugins');
    $outdated = ($pupdates && !empty($pupdates->response)) ? count($pupdates->response) : 0;
    if ($outdated > 0) {
        $add('Plugins', "$outdated plugin(s) need updates", 'high', 'fail',
            'Outdated plugins are the single most common way WordPress sites get breached.',
            'Update every plugin now; enable auto-updates for ones you trust.');
    } else {
        $add('Plugins', 'All plugins are up to date', 'info', 'pass', count($plugins) . ' installed.');
    }
    $inactive = count($plugins) - count($active);
    if ($inactive > 0) {
        $add('Plugins', "$inactive inactive plugin(s) installed", 'low', 'warn',
            'Deactivated plugins still ship code that can be exploited if a flaw is found.',
            'Delete plugins you are not using.');
    }

    // ---- Plugins: auto-update posture (INFORMATIONAL, no grade impact) ----
    // WordPress records per-plugin auto-update opt-ins in the auto_update_plugins option (WP 5.5+). We report
    // how many ACTIVE plugins aren't set to update themselves, as context only: auto-updates pull in security
    // fixes without waiting on a person, but leaving them off is a legitimate choice, so this never deducts.
    if (function_exists('wp_is_auto_update_enabled_for_type') && wp_is_auto_update_enabled_for_type('plugin')) {
        $auto = (array) get_option('auto_update_plugins', array());
        // Reflect the EFFECTIVE state, not just the stored opt-in: a host/filter can force auto-updates on.
        // Feed the WP filter the real update object (from the update_plugins transient) as core does at
        // update time, so a managed host that patches for you isn't misreported as "not auto-updating".
        $resolver = function ($file, $opted_in) use ($pupdates) {
            $item = null;
            if ($pupdates && isset($pupdates->no_update[$file])) {
                $item = $pupdates->no_update[$file];
            } elseif ($pupdates && isset($pupdates->response[$file])) {
                $item = $pupdates->response[$file];
            }
            if ($item === null) {
                $item = (object) array('plugin' => $file);
            }
            // READING core's own filter to learn the EFFECTIVE auto-update decision, exactly as WP does
            // when it renders that column. We never add a filter here and never alter update behaviour:
            // this plugin is strictly read-only and updates come from WordPress.org.
            // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core hook, read only.
            return apply_filters('auto_update_plugin', $opted_in, $item);
        };
        $au = badgerscan_count_no_auto_update($active, $plugins, $auto, $resolver);
        if ($au['counted'] > 0 && $au['no_auto'] === 0) {
            $add('Plugins', 'All active plugins auto-update', 'info', 'pass',
                'Every active plugin is set to update itself, so security fixes land without waiting on a person.');
        } elseif ($au['no_auto'] > 0) {
            $add('Plugins', $au['no_auto'] . ' of ' . $au['counted'] . ' active plugin(s) are not set to auto-update',
                'info', 'info',
                'Auto-updates apply security fixes without waiting on a person. This is context only, not a '
                    . 'deduction: auto-updating is a good default but a valid choice to leave off.',
                'On the Plugins screen you can turn on auto-updates per plugin for the ones you trust.');
        }
    } elseif (function_exists('wp_is_auto_update_enabled_for_type')) {
        // Plugin auto-updates are switched off site-wide (a constant/filter, or a managed host that patches
        // for you). Purely informational, no penalty.
        $add('Plugins', 'Plugin auto-updates are turned off site-wide', 'info', 'info',
            'No plugin will update itself here. That is sometimes deliberate, for example a managed host that '
                . 'patches for you, so this is context only with no penalty.',
            'If your host does not patch plugins for you, consider enabling plugin auto-updates for ones you trust.');
    }

    // ---- Themes ----
    wp_update_themes();
    $tupdates = get_site_transient('update_themes');
    $theme_outdated = ($tupdates && !empty($tupdates->response)) ? count($tupdates->response) : 0;
    if ($theme_outdated > 0) {
        $add('Themes', "$theme_outdated theme(s) need updates", 'medium', 'warn',
            '', 'Update your themes to the latest versions.');
    }
    $themes = wp_get_themes();
    // A theme is only "inactive" if it isn't in use. The active theme AND, when a child theme is active, its
    // PARENT are both in use: a child theme cannot run without its parent, so the parent must never be flagged
    // for deletion. get_stylesheet() = the active theme; get_template() = its parent (equal for a non-child).
    $in_use = array(get_stylesheet() => true, get_template() => true);
    $inactive = 0;
    $has_default_fallback = false;
    foreach ($themes as $slug => $theme) {
        if (empty($in_use[$slug])) {
            $inactive++;
            if (strpos($slug, 'twenty') === 0) {
                $has_default_fallback = true;   // a Twenty* theme kept inactive is the recommended fallback
            }
        }
    }
    // Keep ONE default (a Twenty* theme) as the recommended fallback in case the active theme breaks, so a
    // site doing the right thing (active theme + one default backup) is NOT flagged for the very theme we
    // advise keeping. Only inactive themes beyond that single fallback count toward the attack surface.
    if ($has_default_fallback) {
        $inactive--;
    }
    if ($inactive > 0) {
        $add('Themes', $inactive . ' inactive theme(s) installed', 'low', 'warn',
            '', 'Delete themes you are not using to shrink your attack surface. Keep one default (a Twenty* '
                . 'theme) as a fallback, and never delete the parent of an active child theme.');
    }

    // ---- Users & Access ----
    $admin_id = username_exists('admin');
    // A subscriber who happens to be called "admin" is not the credential-stuffing prize this warns about.
    if ($admin_id && user_can((int) $admin_id, 'edit_posts')) {
        $add('Users & Access', 'A user named "admin" exists', 'medium', 'warn',
            'The "admin" username is the first thing credential-stuffing attacks try.',
            'Create a new administrator with a unique name, then delete "admin".');
    }
    $admins = count(get_users(array('role' => 'administrator', 'fields' => 'ID')));
    if ($admins > 3) {
        $add('Users & Access', "$admins administrator accounts", 'low', 'warn',
            'Every admin is extra blast radius if one account is phished.',
            'Reduce admins to those who genuinely need full access.');
    }
    if (get_option('users_can_register')) {
        $role = get_option('default_role');
        if (in_array($role, array('administrator', 'editor'), true)) {
            $add('Users & Access', "Open registration grants the \"$role\" role", 'high', 'fail',
                'Anyone on the internet can self-register with elevated access.',
                'Set the default role to Subscriber, or turn off open registration.');
        } else {
            $add('Users & Access', 'Open user registration is enabled', 'low', 'warn',
                "New accounts default to \"$role\".",
                'Disable registration under Settings then General if you do not need it.');
        }
    }

    // ---- Login hardening (2FA / brute-force protection) ----
    // Stolen or guessed passwords are the #1 way WordPress sites get broken into. We can't read auth
    // settings, but we CAN see whether a known 2FA / login-limiter / firewall plugin is active.
    $security_slugs = array('wordfence', 'better-wp-security', 'ithemes-security', 'solid-security',
        'all-in-one-wp-security-and-firewall', 'sucuri-scanner', 'two-factor', 'wp-2fa', 'google-authenticator',
        'miniorange-2-factor-authentication', 'limit-login-attempts-reloaded', 'wp-limit-login-attempts',
        'loginizer', 'wps-hide-login', 'wp-fail2ban', 'duo-wordpress', 'defender-security', 'jetpack',
        'wp-cerber', 'wp-simple-firewall', 'ninjafirewall', 'ithemes-security-pro', 'solid-security-pro',
        'all-in-one-wp-security-and-firewall-premium', 'wordfence-login-security');
    // Network-activated plugins live in a network option, so a multisite network that activates its
    // security plugin everywhere would otherwise be told it has none, and be denied A+ for it.
    $sec_sitewide = (function_exists('is_multisite') && is_multisite())
        ? array_keys((array) get_site_option('active_sitewide_plugins', array()))
        : array();
    $has_login_protection = false;
    foreach (array_merge($active, $sec_sitewide) as $plugin_path) {
        // Exact directory, not a substring: 'jetpack-boost' is not Jetpack and provides no login
        // protection, so a substring match credited sites that have none.
        $slug = strtolower((string) strtok((string) $plugin_path, '/'));
        if (in_array($slug, $security_slugs, true)) { $has_login_protection = true; break; }
    }
    if (!$has_login_protection) {
        // MEDIUM, not high: this is a heuristic (we look for known 2FA/security plugin SLUGS), so a site
        // protected another way (host/SSO 2FA, custom code, an uncommon plugin) would be a false high — and
        // one heuristic hardening gap shouldn't cap an otherwise-clean site's whole grade. Still surfaced
        // prominently; confirmed login problems (admin username, user enumeration) carry the high severity.
        $add('Users & Access', 'No two-factor or login-protection plugin detected', 'medium', 'fail',
            'Nothing we can see is requiring a second factor or slowing brute-force attempts, and stolen/guessed '
                . 'passwords are the most common way WordPress sites are broken into.',
            'Add two-factor authentication for every admin and a brute-force / login-rate-limit guard.');
    } else {
        $add('Users & Access', 'Login protection is active', 'info', 'pass',
            'A two-factor or brute-force-protection plugin is installed.');
    }

    // ---- User enumeration (usernames leaking via the REST API) ----
    // A bounded, best-effort anonymous request to our OWN REST users endpoint, with TLS verification ON.
    // If that fails we retry once WITHOUT verification ONLY when the site's own host is loopback/private/dev,
    // where self-signed or private-CA certs are normal (a MITM on a box's request to its own internal URL
    // implies the box is already owned). On a real PUBLIC host a cert failure is the exact signal of an active
    // MITM, so we must NOT silence it: we let the error stand and skip the check. Read-only: only GETs.
    $rest_url = rest_url('wp/v2/users');
    $rest = wp_remote_get($rest_url, array('timeout' => 6, 'limit_response_size' => 256 * 1024));
    if (is_wp_error($rest) && badgerscan_is_local_host(wp_parse_url(home_url(), PHP_URL_HOST))) {
        // sslverify off ONLY for loopback / RFC1918 / reserved-TLD hosts, which is what the guard on this
        // line establishes; self-signed certs are normal there. NEVER on a public host, where a cert failure
        // is the signature of an on-path attacker and must not be silenced.
        $rest = wp_remote_get($rest_url, array('timeout' => 6, 'sslverify' => false, 'limit_response_size' => 256 * 1024));
    }
    if (!is_wp_error($rest)) {
        $code  = wp_remote_retrieve_response_code($rest);
        $users = json_decode(wp_remote_retrieve_body($rest), true);
        if ($code === 200 && is_array($users) && !empty($users) && isset($users[0]['slug'])) {
            $add('Users & Access', 'Usernames are exposed via the REST API', 'medium', 'warn',
                'Anyone can list your usernames at /wp-json/wp/v2/users, the first half of a brute-force or '
                    . 'credential-stuffing attack.',
                'Block user enumeration (a security plugin can do this) or restrict the REST users endpoint.');
        } elseif ($code === 200 || $code === 401) {
            $add('Users & Access', 'No public user enumeration', 'info', 'pass',
                'The REST users endpoint does not expose your usernames anonymously.');
        }
    }

    // ---- Configuration ----
    if (defined('DISABLE_WP_CRON') && DISABLE_WP_CRON) {
        $add('Configuration', 'WordPress cron (wp-cron) is disabled', 'low', 'warn',
            'DISABLE_WP_CRON is set, so scheduled tasks (including BadgerScan\'s daily Pro scan) only run if '
                . 'a real server cron is configured to hit wp-cron.php.',
            'Confirm a system cron triggers wp-cron.php, or re-enable wp-cron if you rely on scheduled tasks.');
    }
    if (defined('WP_DEBUG') && WP_DEBUG) {
        $add('Configuration', 'Debug mode (WP_DEBUG) is on', 'medium', 'warn',
            'Debug output can leak file paths and error details to visitors.',
            "Set define('WP_DEBUG', false); in wp-config.php for production.");
    }
    if (!defined('DISALLOW_FILE_EDIT') || !DISALLOW_FILE_EDIT) {
        $add('Configuration', 'The dashboard file editor is enabled', 'medium', 'warn',
            'A compromised admin can edit plugin/theme PHP straight from the browser, an instant backdoor.',
            "Add define('DISALLOW_FILE_EDIT', true); to wp-config.php.");
    }
    // Reading core's own filter to learn whether XML-RPC is effectively enabled. We never add a filter to
    // it, and never change the setting.
    // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core hook, read only.
    if (apply_filters('xmlrpc_enabled', true)) {
        // Title stays identical in both branches: the server pairs this finding with the external
        // reachability probe by title, and the neutral severity+status is what tells it we vouched for this.
        // On multisite, network-activated plugins live in a network option, not active_plugins, so a network
        // running Jetpack everywhere would otherwise look like it has no XML-RPC consumer at all.
        $sitewide = (function_exists('is_multisite') && is_multisite())
            ? array_keys((array) get_site_option('active_sitewide_plugins', array()))
            : array();
        $xmlrpc_needed_by = badgerscan_xmlrpc_consumer(array_merge($active, $sitewide));
        if ($xmlrpc_needed_by !== null) {
            $add('Configuration', 'XML-RPC is enabled', 'info', 'info',
                $xmlrpc_needed_by . ' is active on this site and uses XML-RPC when it is connected to '
                    . 'WordPress.com, so having it enabled is expected here rather than a misconfiguration.',
                'Keep XML-RPC on for ' . $xmlrpc_needed_by . '. To contain the risk without breaking it, '
                    . 'allow only that plugin\'s published IP ranges through to xmlrpc.php, or put login '
                    . 'rate-limiting in front of it and use two-factor on admin accounts.');
        } else {
            $add('Configuration', 'XML-RPC is enabled', 'low', 'warn',
                'XML-RPC is a second way to sign in to your site. Unless your security plugin covers it too, '
                    . 'the login-attempt limits that guard your normal login page may not apply here. It can '
                    . 'also be used to bounce traffic at other sites.',
                'If you do not use the WordPress mobile app or a remote publishing tool, block xmlrpc.php at '
                    . 'your web server and switch XML-RPC off. If you do use one, keep it and put login '
                    . 'rate-limiting in front of xmlrpc.php instead.');
        }
    }
    global $wpdb;
    if ($wpdb->prefix === 'wp_') {
        $add('Configuration', 'Default database table prefix (wp_)', 'low', 'info',
            'A non-default prefix marginally slows blind SQL-injection automation.',
            'Optional hardening only: use a custom table prefix on new installs.');
    }

    // ---- Exposure (sensitive files present in the web root) ----
    $exposed = array();
    // WP_CONTENT_DIR is the right anchor here, not a hardcoded guess: WP_DEBUG_LOG writes to
    // wp-content/debug.log by definition, and WordPress exposes no function for the content directory.
    if (defined('WP_CONTENT_DIR') && file_exists(WP_CONTENT_DIR . '/debug.log')) {
        $exposed[] = 'wp-content/debug.log';
    }
    foreach (array('wp-config.php.bak', 'wp-config.bak', 'wp-config.php~', '.env',
                   'backup.sql', 'database.sql', 'dump.sql') as $name) {
        if (file_exists(ABSPATH . $name)) {
            $exposed[] = $name;
        }
    }
    if ($exposed) {
        // "Exposed files" (not "Exposure") so it doesn't collide with the external scan's "Exposure" category
        // (harvestable info: emails/WHOIS/user enumeration) in the combined report's by-category view.
        // From inside we can only see that the file EXISTS in the web root. Unlike readme.html, the outside
        // scan does not request these paths, so nothing confirms whether the server serves them: say only
        // what we saw.
        // Severity stays high regardless: a credentials file sitting in the web root is a latent exposure
        // that one config change or host migration turns into a real one.
        $add('Exposed files', count($exposed) . ' sensitive file(s) present in your web root', 'high', 'fail',
            'Found: ' . implode(', ', $exposed) . '. We can see these files exist, but we do not try to '
            . 'download them from outside, so whether a visitor can fetch them depends on your web server rules.',
            'Move these outside the public web root, or delete them. They can hold credentials, so relying '
            . 'on a server rule to hide them is not enough on its own.');
    }
    if (file_exists(ABSPATH . 'readme.html')) {
        // We can only see that the FILE exists. Whether visitors can read it is the web server's decision,
        // which only the outside scan observes, so this must not assert a disclosure we have not seen.
        $add('Exposed files', 'readme.html is present in your web root', 'low', 'warn',
            'readme.html exists in your web root. It confirms to anyone scanning that you run WordPress, and '
                . 'on older releases it names the version. Whether visitors can actually read it depends on '
                . 'your web server, which the full outside scan checks.',
            'Block /readme.html at your web server, or delete the file if your host gives you file access '
                . '(WordPress restores it on every update, so automate the removal).');
    }

    // ---- Transport ----
    // Judge this by the site's canonical address (Site/Home URL), NOT is_ssl(): is_ssl() only reflects how
    // THIS admin request happened to arrive (e.g. an admin browsing wp-admin over https through a proxy),
    // which says nothing about whether the public site is actually served over HTTPS.
    if (strpos(home_url(), 'https://') !== 0) {
        // Canonical address is http. Probe whether a working HTTPS certificate actually exists, so we can tell
        // "you have HTTPS, just enforce it" from "the certificate is invalid" from "we couldn't confirm". GET, read-only.
        $https_url = set_url_scheme(home_url('/'), 'https');
        $args = array('timeout' => 6, 'redirection' => 0, 'limit_response_size' => 4096, 'sslverify' => true);
        $probe = wp_remote_get($https_url, $args);
        // A loopback/private/dev host legitimately runs a self-signed cert, so a strict-TLS failure there does
        // NOT mean "no HTTPS"; retry once without verification to detect it. Never relax this on a public host.
        if (is_wp_error($probe) && badgerscan_is_local_host(wp_parse_url(home_url(), PHP_URL_HOST))) {
            // Same rule as the REST probe above: relaxed TLS only for local/private hosts, never public.
            $args['sslverify'] = false;
            $probe = wp_remote_get($https_url, $args);
        }
        if (!is_wp_error($probe) && (int) wp_remote_retrieve_response_code($probe) > 0) {
            // A valid certificate answered over https; the site just isn't set to use it.
            $add('Transport', 'HTTPS is not enforced', 'high', 'fail',
                'You already have a working HTTPS certificate, but your WordPress address is set to http, so pages, logins, and admin sessions still load over plain HTTP and can be read or hijacked on the network.',
                'Switch your Site Address and Home URL to https under Settings then General, then add a redirect from http to https. No new certificate is needed.');
        } else {
            // Distinguish "a certificate answered but did not validate" (a TLS-layer error: the connection
            // reached https) from "we could not reach https at all" (connect/timeout/DNS). Only the former
            // justifies talking about the certificate; a connection failure is INCONCLUSIVE, so we must not
            // tell a site that may well have a certificate to go install one.
            $err = is_wp_error($probe) ? strtolower($probe->get_error_message()) : '';
            $tls_error = (strpos($err, 'certificate') !== false) || (strpos($err, 'ssl') !== false) || (strpos($err, 'tls') !== false);
            if ($tls_error) {
                $add('Transport', 'HTTPS certificate is not valid', 'high', 'fail',
                    'Your site answers on https, but the certificate did not validate (it may be expired, self-signed, or issued for a different domain), so browsers show a security warning and logins and admin sessions are not actually protected.',
                    'Renew or reinstall a valid certificate for this exact domain (most hosts offer a free one), then switch your Site Address and Home URL to https and add a redirect from http to https.');
            } else {
                $add('Transport', 'Site loads over HTTP; HTTPS could not be confirmed', 'medium', 'warn',
                    'Your site is served over plain HTTP and this check could not reach it over https to confirm a certificate (the request may be blocked from your server), so we cannot tell whether one exists. Over plain HTTP, logins and admin sessions travel in cleartext.',
                    'Open your site with https in a browser: if it loads with no warning, just switch your Site Address and Home URL to https and add a redirect from http to https. If it does not load, install an SSL certificate (most hosts offer a free one) first.');
            }
        }
    } else {
        $add('Transport', 'Served over HTTPS', 'info', 'pass');
    }

    // ---- Integrity: core files vs the official WordPress.org checksums ----
    // The single highest-signal compromise check: if a core file's hash doesn't match the official
    // release, something (or someone) changed it. The hashes come from WordPress.org over verified https
    // only, and when they can't be fetched the scan says so rather than staying silent: a missing check
    // must never read as a clean one.
    // The checksums of the PACKAGE that was installed, as core's own Core_Upgrader::check_files() does:
    // version.php records it in $wp_local_package. The site's display language says nothing about which
    // package is on disk, and the wrong package's hashes differ for version.php and friends.
    global $wp_local_package;
    $package_locale = (isset($wp_local_package) && is_string($wp_local_package) && $wp_local_package !== '') ? $wp_local_package : 'en_US';
    $checksums = badgerscan_core_checksums($core_version, $package_locale);
    $integrity_known = false;
    if ($checksums) {
        // Also pull the pending-update target's official hashes (when a core update is available), so a scan
        // that lands MID-UPDATE can distinguish a benignly-shifted file (already the release being installed)
        // from a tampered one. See badgerscan_reconcile_core(): the match must be against a real WP.org
        // release, never a local flag an attacker could set. Only fetched when an update is actually pending.
        $target = $latest ? badgerscan_core_checksums($latest, $package_locale) : null;
        $r = badgerscan_reconcile_core($checksums, $target, ABSPATH);
        $extra = badgerscan_unknown_core_files(ABSPATH, $checksums, $target);
        if ($r['modified']) {
            $sample = implode(', ', array_slice($r['modified'], 0, 5));
            $add('Integrity', count($r['modified']) . ' core file(s) do not match the official release', 'critical', 'fail',
                'Changed core files are a strong sign of a compromise or injected backdoor. Affected: ' . $sample
                    . (count($r['modified']) > 5 ? ', and more.' : '.'),
                'Reinstall WordPress from Dashboard then Updates then Re-install, then investigate how the files changed.');
        } elseif ($r['shifted'] > 0) {
            // Every mismatch reconciled to the release being installed: a core update is in flight, not a
            // compromise. Say so plainly instead of alarming, and invite a re-scan once it settles.
            $add('Integrity', 'WordPress core update in progress', 'info', 'pass',
                $r['shifted'] . " core file(s) already match the release being installed ($latest). Re-scan once the update finishes to confirm a clean install.");
        } elseif ($r['checked'] > 0 && $r['complete']) {
            $add('Integrity', 'Core files match the official release', 'info', 'pass', $r['checked'] . ' core files verified.');
        } elseif ($r['checked'] > 0) {
            $add('Integrity', 'Core files only partly verified', 'low', 'warn',
                $r['checked'] . ' core files matched, but the check stopped before covering every file.',
                'Run the scan again. If this keeps happening, reinstall WordPress from Dashboard then Updates then Re-install.');
        }
        $integrity_known = $r['checked'] > 0 || $r['modified'];
        if ($extra['malicious']) {
            $add('Integrity', count($extra['malicious']) . ' unknown file(s) with backdoor code in wp-admin or wp-includes', 'critical', 'fail',
                'These files are not part of WordPress and contain code patterns common to backdoors. Found: '
                    . implode(', ', array_slice($extra['malicious'], 0, 5)) . '.',
                'Reinstall WordPress from Dashboard then Updates then Re-install, delete these files, then rotate your passwords and salts.');
        } elseif ($extra['files']) {
            $add('Integrity', count($extra['files']) . ' unknown PHP file(s) in wp-admin or wp-includes', 'medium', 'warn',
                'These files are not part of WordPress ' . $core_version . '. Leftovers from an old manual update are '
                    . 'harmless, but nothing else belongs there. Found: ' . implode(', ', array_slice($extra['files'], 0, 5))
                    . (count($extra['files']) > 5 ? ', and more.' : '.'),
                'If you did not put them there, delete them and reinstall WordPress from Dashboard then Updates then Re-install.');
        }
        if (!$extra['complete'] && !$extra['unreadable'] && !$extra['malicious']) {
            $add('Integrity', 'wp-admin and wp-includes only partly checked for unknown files', 'low', 'warn',
                'The check for files that are not part of WordPress stopped before covering both folders (too many '
                    . 'files, or it ran out of time).',
                'Run the scan again. If this keeps happening, reinstall WordPress from Dashboard then Updates then Re-install.');
        }
        if ($extra['unreadable']) {
            $add('Integrity', count($extra['unreadable']) . ' folder(s) in wp-admin or wp-includes could not be read', 'medium', 'warn',
                'The scan could not list these folders, so it could not check what is inside them. A folder the web server '
                    . 'can enter but not list is a known way to hide a backdoor. Found: ' . implode(', ', $extra['unreadable']) . '.',
                'Check the folder permissions (folders are normally 755). If you did not set them this way, reinstall WordPress from Dashboard then Updates then Re-install.');
        }
    }
    if (!$integrity_known) {
        // A release always has published checksums, so failing to get them (or to hash anything) for one is
        // worth more attention than for a beta or nightly build, which may simply have none yet.
        $prerelease = strpos((string) $core_version, '-') !== false;
        $add('Integrity', 'Core files could not be verified', $prerelease ? 'low' : 'medium', 'warn',
            'This scan could not compare your core files with the official WordPress ' . $core_version . ' release: '
                . 'WordPress.org\'s checksums could not be fetched over a verified HTTPS connection'
                . ($prerelease ? ' (none may be published yet for this pre-release)' : '') . ', or no core file could be read.',
            'Run the scan again later. If this keeps happening, check that your server can reach api.wordpress.org over HTTPS.');
    }

    // ---- Integrity: executable code where only media belongs ----
    // PHP under uploads CAN be a post-breach backdoor, but some legit plugins drop PHP there too (empty
    // "Silence is golden" index.php stubs to block directory listing, cache or icon helpers). So every PHP
    // file is read for backdoor code, and only those that match are CRITICAL. A .htaccess or .user.ini that
    // makes files executable is flagged with them. See badgerscan_scan_uploads().
    // Ask WordPress where uploads live rather than assuming wp-content/uploads: the old WP_CONTENT_DIR
    // fallback broke on a custom UPLOADS path or a multisite install, where it would have scanned a
    // directory that does not exist (or worse, the wrong one). If WordPress cannot tell us, we scan nothing.
    $uploads = wp_get_upload_dir();
    $upath = !empty($uploads['basedir']) ? $uploads['basedir'] : '';
    if ($upath && is_dir($upath)) {
        $u = badgerscan_scan_uploads($upath, microtime(true) + 25);
        if ($u['suspicious']) {
            $add('Integrity', count($u['suspicious']) . ' suspicious file(s) in your uploads folder', 'critical', 'fail',
                'These contain code patterns common to backdoors (eval, base64_decode, shell access), could not be fully '
                    . 'checked, or are server settings that make uploaded files run as code. Found: ' . implode(', ', array_slice($u['suspicious'], 0, 5)) . '.',
                'Review each one now. If you did not put it there, remove it and rotate your passwords and salts.');
        }
        // Reported alongside the suspicious files, never instead of them.
        if ($u['other'] > 0) {
            $add('Integrity', $u['other'] . ' PHP file(s) in your uploads folder', 'low', 'warn',
                'None matched a known backdoor pattern, but uploads should hold only media, and a disguised backdoor can '
                    . 'avoid any pattern list. Found: ' . implode(', ', $u['other_names']) . ($u['other'] > count($u['other_names']) ? ', and more.' : '.'),
                'Confirm each belongs to a plugin you trust, and block PHP execution under uploads as defence in depth.');
        }
        if ($u['unreadable']) {
            $add('Integrity', count($u['unreadable']) . ' folder(s) in your uploads folder could not be read', 'medium', 'warn',
                'The scan could not list these folders, so it could not check what is inside them. A folder the web server '
                    . 'can enter but not list is a known way to hide a backdoor. Found: ' . implode(', ', $u['unreadable']) . '.',
                'Check the folder permissions (folders are normally 755), and look inside them from your hosting file manager.');
        }
        if (!$u['complete'] && !$u['suspicious'] && !$u['unreadable']) {
            $add('Integrity', 'Uploads folder only partly checked', 'info', 'warn',
                'The uploads folder is very large, so the check for executable files stopped before covering all of it.');
        }
    }

    // ---- Server (the platform underneath WordPress) ----
    $php = PHP_VERSION;
    $branch = implode('.', array_slice(explode('.', $php), 0, 2));
    // Branches whose security support has ended (update this list over time).
    $eol_branches = array('5.6', '7.0', '7.1', '7.2', '7.3', '7.4', '8.0', '8.1');
    if ((int) $php < 7 || in_array($branch, $eol_branches, true)) {
        $add('Server', "PHP $php is past end-of-life", 'high', 'fail',
            'End-of-life PHP stops getting security patches, so known PHP vulnerabilities stay open on your host.',
            'Ask your host to move you to a supported PHP version (8.2 or newer).');
    } else {
        $add('Server', "PHP $php", 'info', 'pass', 'Running a supported PHP branch.');
    }

    // ---- Configuration: authentication secrets ----
    $salt_missing = false;
    $salt_default = false;
    foreach (array('AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY',
                   'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT') as $k) {
        if (!defined($k)) {
            $salt_missing = true;
            continue;
        }
        $val = (string) constant($k);
        if ($val === '' || strpos($val, 'put your unique phrase here') !== false) {
            $salt_default = true;
        }
    }
    if ($salt_missing || $salt_default) {
        $add('Configuration', 'Authentication keys and salts are weak or unset', 'high', 'fail',
            'Default or missing secret keys let stolen session cookies stay valid and weaken security nonces.',
            'Generate fresh values at api.wordpress.org/secret-key/1.1/salt and set them in wp-config.php.');
    }
    if (is_ssl() && (!defined('FORCE_SSL_ADMIN') || !FORCE_SSL_ADMIN)) {
        $add('Configuration', 'The admin area is not forced to HTTPS', 'low', 'warn',
            'Without FORCE_SSL_ADMIN a misconfigured link can load wp-admin over plain HTTP.',
            "Add define('FORCE_SSL_ADMIN', true); to wp-config.php.");
    }

    // ---- Inventory (slugs + versions only) so the backend can re-match it against the vuln DB for
    //      Pro new-CVE alerts. Read-only metadata, never content. Capped to keep the payload bounded.
    $inventory = array(array('kind' => 'core', 'slug' => 'wordpress', 'version' => $core_version));
    foreach ($plugins as $file => $pdata) {
        $slug = dirname($file);
        if ($slug === '.' || $slug === '') {
            $slug = basename($file, '.php');
        }
        $inventory[] = array('kind' => 'plugin', 'slug' => badgerscan_clip($slug, 128),
                             'version' => badgerscan_clip(isset($pdata['Version']) ? (string) $pdata['Version'] : '', 32));
    }
    foreach ($themes as $stylesheet => $theme) {
        $inventory[] = array('kind' => 'theme', 'slug' => badgerscan_clip((string) $stylesheet, 128),
                             'version' => badgerscan_clip((string) $theme->get('Version'), 32));
    }
    $inventory = array_slice($inventory, 0, 400);

    return array($f, $core_version, $inventory);
}

// --------------------------------------------------------------------------- admin page render

function badgerscan_render_page() {
    // add_menu_page() already gates this on the same capability; belt and braces so the callback is safe even
    // if something else ever calls it directly.
    if (!current_user_can(badgerscan_cap())) {
        return;
    }
    $uid       = get_current_user_id();
    $result    = get_transient('badgerscan_result_' . $uid);
    // Consume it NOW, before any rendering: a single result should show once, and clearing it up front means
    // even an unexpected render error can never wedge this page (re-fatalling) for the transient's lifetime.
    if ($result !== false) {
        delete_transient('badgerscan_result_' . $uid);
    }
    $account = badgerscan_api_base() . '/account';
    ?>
    <div class="wrap bs-wrap">
        <div class="bs-head">
            <span class="dashicons dashicons-shield" style="font-size:30px;height:30px;width:30px;color:#e8651e;"></span>
            <span class="bs-mark"><span style="color:#1b2430">Badger</span><span style="color:#e8651e">Scan</span></span>
        </div>
        <p style="max-width:640px;color:#50596b;">
            An authenticated security scan of this WordPress site, the inside view a passive external
            scan can&rsquo;t reach. It is <strong>read-only</strong>: it reports versions, counts, and flags,
            never your content or passwords.
        </p>

        <?php
        // Read-only UI flag: it only decides whether to show a confirmation notice, and changes no state,
        // so there is no form submission here for a nonce to protect.
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display-only flag, no state change.
        if (isset($_GET['disconnected'])) : ?>
            <div class="notice notice-success"><p>This site has been disconnected. Scans will no longer save to your dashboard.</p></div>
        <?php endif; ?>

        <?php if (function_exists('is_multisite') && is_multisite() && get_option('badgerscan_consent') && !get_option('badgerscan_consent_network') && get_option('badgerscan_auto_daily', 1)) : ?>
            <div class="notice notice-warning"><p>Automatic scans for this site are paused. Since version 0.5.29 only a network administrator can turn them on, because the scan covers the whole network. Run a scan below to turn them back on.</p></div>
        <?php endif; ?>

        <!-- Data + service disclosure (required: this plugin uses an external service) -->
        <div style="margin:14px 0;padding:12px 16px;border:1px solid #ccd0d4;border-left:4px solid #d97a3d;background:#fff;max-width:640px;border-radius:4px;">
            <strong>What gets sent.</strong> When you run a scan, read-only findings (your site address,
            your plugin, theme, and core versions, counts, configuration flags, and the names of any
            out-of-place files it flags) are sent to the BadgerScan service at
            <code>badgerscan.cyberbadger.ca</code> to calculate your grade. It never sends your post
            content, usernames, or passwords. Unless you switch it off below, this also happens once a day
            without a click. If you connect an account, the plugin also asks the service
            every 15 minutes whether you queued a re-scan from your dashboard, sending only your site
            address, the plugin version, and your connect key.
            <a href="<?php echo esc_url(badgerscan_api_base() . '/privacy'); ?>" target="_blank" rel="noopener noreferrer">Privacy</a> &middot;
            <a href="<?php echo esc_url(badgerscan_api_base() . '/terms'); ?>" target="_blank" rel="noopener noreferrer">Terms</a>.
        </div>

        <!-- Scan FIRST: the grade is what makes the connect/upsell land, so we show only a one-click run
             button here and surface "save this + go Pro" AFTER the result, at peak intent. -->
        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" style="margin:18px 0;">
            <?php wp_nonce_field('badgerscan_scan'); ?>
            <input type="hidden" name="action" value="badgerscan_scan">
            <input type="hidden" name="badgerscan_prefs" value="1">
            <p style="margin:0;"><button type="submit" class="bs-btn" style="font-size:15px;padding:12px 26px;"><?php echo esc_html($result ? 'Re-run security scan' : 'Run security scan'); ?></button></p>
            <p style="margin:9px 0 0;font-size:12px;color:#8a93a3;max-width:560px;">By running a scan you agree to send the read-only scan data described above to the BadgerScan service.</p>
            <?php // Governs ALL recurring contact: the daily scan and the 15-minute dashboard poll. Consent
                  // itself is never deleted; this switch is the thing both callbacks consult. See the
                  // handler for why the two are kept separate. ?>
            <p style="margin:8px 0 0;font-size:12px;color:#50596b;">
                <label><input type="checkbox" name="badgerscan_auto_daily" value="1" <?php checked(1, (int) get_option('badgerscan_auto_daily', 1)); ?>>
                Contact BadgerScan automatically: scan once a day, and check every 15 minutes for a
                re-scan you queue from your dashboard</label>
            </p>
        </form>

        <?php
        if ($result) {
            if (!empty($result['error'])) {
                echo '<div class="notice notice-error" style="margin-top:16px;"><p>'
                   . 'Couldn&rsquo;t reach the BadgerScan service: <code>' . esc_html(badgerscan_s($result, 'error')) . '</code>. '
                   . 'Your site was not changed. Please try again shortly.</p></div>';
                // Keep the connect / status panel visible even when the scan failed, so a transient service
                // error doesn't hide the user's connection status or their way to connect an account.
                badgerscan_render_connect($account);
            } else {
                badgerscan_render_result($result);
                badgerscan_render_tier($result, $account);
                // A key was sent but the backend didn't recognize it -> the scan did NOT save. Surface that
                // truthfully so the user re-enters the key instead of believing they're connected. A site-cap
                // rejection is a DIFFERENT case (the key IS valid), so it's excluded here and messaged on its own.
                $at_cap = !empty($result['at_site_cap']);
                $key_failed = !empty($result['key_sent']) && empty($result['attributed']) && !$at_cap;
                $saved_email = isset($result['account_email']) ? $result['account_email'] : '';
                $site_limit = isset($result['site_limit']) ? intval($result['site_limit']) : 0;
                $why = !empty($result['key_other_site']) ? 'other_site' : (!empty($result['legacy_new_site']) ? 'legacy_new' : '');
                badgerscan_render_connect($account, $key_failed, $saved_email, $at_cap, $site_limit, $why);
            }
        } else {
            badgerscan_render_connect($account);
        }
        ?>
    </div>
    <?php
}

/** Normalize a grade to its base letter (A/B/C/D/F) for selecting a ramp class. */
function badgerscan_gbase($g) {
    $g = strtoupper((string) $g);
    $c = strlen($g) ? $g[0] : 'F';
    return in_array($c, array('A', 'B', 'C', 'D', 'F'), true) ? $c : 'F';
}

function badgerscan_render_result($r) {
    $grade = isset($r['overall_grade']) ? $r['overall_grade'] : '?';
    $score = isset($r['overall_score']) ? intval($r['overall_score']) : 0;
    $gb    = badgerscan_gbase($grade);
    $cats  = (isset($r['categories']) && is_array($r['categories'])) ? $r['categories'] : array();
    $rank  = array('critical' => 5, 'high' => 4, 'medium' => 3, 'low' => 2, 'info' => 1);
    ?>
    <div class="bs-card bs-hero bs-pop" style="margin-top:20px;">
        <div class="bs-grade bs-gb-<?php echo esc_attr($gb); ?>"><?php echo esc_html($grade); ?></div>
        <div style="position:relative;">
            <?php $bs_combined = (isset($r['grade_scope']) && $r['grade_scope'] === 'combined'); ?>
            <span class="bs-pill"><span class="bs-dot"></span><?php echo esc_html($bs_combined ? 'Inside + outside, combined' : 'Authenticated internal scan'); ?></span>
            <div class="bs-eyebrow" style="margin-top:9px;"><?php echo esc_html($bs_combined ? 'Combined security grade' : 'Inside security grade'); ?></div>
            <div style="font-size:22px;font-weight:800;line-height:1.1;margin-top:1px;">
                <span class="bs-g-<?php echo esc_attr($gb); ?>"><?php echo esc_html($score); ?></span><span style="color:#8a93a3;font-size:15px;font-weight:600;">/100 &middot; <?php echo esc_html(isset($r['sent']) ? intval($r['sent']) : 0); ?> checks</span>
            </div>
        </div>
    </div>
    <?php
    // ---- Top priorities: the worst fails/warns across every category, so urgency leads ----
    $flagged = array();
    foreach ($cats as $cat) {
        foreach ((isset($cat['findings']) && is_array($cat['findings']) ? $cat['findings'] : array()) as $fi) {
            $st = isset($fi['status']) ? $fi['status'] : 'info';
            $sv = isset($fi['severity']) ? $fi['severity'] : 'info';
            // Zero-weight advisories are excluded: a site that hardened correctly gets no to-do.
            if (($st === 'fail' || $st === 'warn') && $sv !== 'info') {
                $flagged[] = $fi;
            }
        }
    }
    usort($flagged, function ($a, $b) use ($rank) {
        $ra = isset($rank[$a['severity']]) ? $rank[$a['severity']] : 0;
        $rb = isset($rank[$b['severity']]) ? $rank[$b['severity']] : 0;
        return $rb - $ra;
    });
    if ($flagged) {
        echo '<div class="bs-card bs-pop" style="border-left:4px solid #e8651e;">';
        echo '<div class="bs-eyebrow" style="color:#c24e12;">Fix these first</div>';
        echo '<ul style="margin:8px 0 0;list-style:none;padding:0;">';
        foreach (array_slice($flagged, 0, 5) as $fi) {
            $sev = isset($fi['severity']) ? $fi['severity'] : 'info';
            echo '<li class="bs-fi"><span class="bs-glyph bs-sev-' . esc_attr(preg_replace('/[^a-z]/', '', strtolower($sev))) . '">!</span>';
            echo '<div><span style="font-weight:600;color:#1d2327;">' . esc_html(isset($fi['title']) ? $fi['title'] : '') . '</span>';
            if (!empty($fi['remediation'])) {
                echo '<div style="color:#c24e12;font-size:13px;margin-top:2px;">&rarr; ' . esc_html($fi['remediation']) . '</div>';
            }
            echo '</div></li>';
        }
        echo '</ul></div>';
    }

    // ---- CVE teaser: a concrete count on THIS site, with the specifics locked behind Pro ----
    $cve = isset($r['cve_matches']) ? intval($r['cve_matches']) : 0;
    if ($cve > 0 && empty($r['pro'])) {
        echo '<div class="bs-card bs-pop" style="border-left:4px solid #b91c1c;">';
        echo '<strong style="color:#b91c1c;">' . esc_html($cve) . ' known vulnerabilit' . ($cve === 1 ? 'y' : 'ies') . ' match your installed versions.</strong>';
        echo '<p style="color:#50596b;font-size:13px;margin:6px 0 0;">These are publicly documented CVEs for the exact plugin, theme, or core versions you run, the kind attackers actively scan for. Connect a Pro account to see the specific CVE IDs and how to fix each one.</p>';
        echo '</div>';
    }

    // ---- Per-category detail, WORST grade first; within a category, fails/warns before passes ----
    usort($cats, function ($a, $b) {
        $sa = isset($a['score']) ? intval($a['score']) : 100;
        $sb = isset($b['score']) ? intval($b['score']) : 100;
        return $sa - $sb;
    });
    foreach ($cats as $cat) {
        $cgrade = isset($cat['grade']) ? $cat['grade'] : '';
        $cscore = isset($cat['score']) ? intval($cat['score']) : 0;
        $cgb    = badgerscan_gbase($cgrade);
        $findings = (isset($cat['findings']) && is_array($cat['findings'])) ? $cat['findings'] : array();
        usort($findings, function ($a, $b) use ($rank) {
            $oa = (isset($a['status']) && ($a['status'] === 'fail' || $a['status'] === 'warn')) ? 1 : 0;
            $ob = (isset($b['status']) && ($b['status'] === 'fail' || $b['status'] === 'warn')) ? 1 : 0;
            if ($oa !== $ob) { return $ob - $oa; }
            $ra = isset($rank[$a['severity']]) ? $rank[$a['severity']] : 0;
            $rb = isset($rank[$b['severity']]) ? $rank[$b['severity']] : 0;
            return $rb - $ra;
        });
        echo '<div class="bs-card bs-pop">';
        echo '<div style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:8px;">';
        echo '<h3 style="margin:0;font-size:15px;">' . esc_html(isset($cat['category']) ? $cat['category'] : '') . '</h3>';
        echo '<span class="bs-gpill bs-gb-' . esc_attr($cgb) . '" title="' . esc_attr($cscore) . '/100">' . esc_html($cgrade) . '</span>';
        echo '</div>';
        echo '<ul style="margin:0;list-style:none;padding:0;">';
        foreach ($findings as $fi) {
            $st  = isset($fi['status']) ? $fi['status'] : 'info';
            $sev = isset($fi['severity']) ? $fi['severity'] : 'info';
            // Plain UTF-8 marks rather than HTML entities, so the glyph can go through esc_html() like every
            // other output instead of being echoed raw (an unescaped echo in a security plugin is a bad look
            // even when the value is a literal we control).
            if ($st === 'pass') { $glyph = "\xE2\x9C\x93"; $gclass = 'bs-gb-A'; }               // check mark
            elseif ($st === 'fail' || $st === 'warn') { $glyph = '!'; $gclass = 'bs-sev-' . preg_replace('/[^a-z]/', '', strtolower($sev)); }
            else { $glyph = "\xE2\x80\xA2"; $gclass = 'bs-sev-low'; }                            // bullet
            echo '<li class="bs-fi">';
            echo '<span class="bs-glyph ' . esc_attr($gclass) . '">' . esc_html($glyph) . '</span>';
            echo '<div><span class="bs-sev bs-sev-' . esc_attr(preg_replace('/[^a-z]/', '', strtolower($sev))) . '">' . esc_html(strtoupper($sev)) . '</span> '
               . '<span style="color:#1d2327;">' . esc_html(isset($fi['title']) ? $fi['title'] : '') . '</span>';
            if (!empty($fi['evidence'])) {
                echo '<div style="color:#8a93a3;font-size:12px;margin-top:2px;font-family:ui-monospace,Menlo,monospace;word-break:break-word;">' . esc_html($fi['evidence']) . '</div>';
            }
            if (!empty($fi['remediation'])) {
                echo '<div style="color:#50596b;font-size:13px;margin-top:3px;">' . esc_html($fi['remediation']) . '</div>';
            }
            echo '</div></li>';
        }
        echo '</ul></div>';
    }
}

/** After a scan, the Pro upsell, dynamic on the result and led by the real moats (the combined external +
 *  internal report and the specific CVEs), not the commodity history/daily features. $r['pro'] decides. */
function badgerscan_render_tier($r, $account) {
    $pro   = !empty($r['pro']);
    $grade = badgerscan_gbase(isset($r['overall_grade']) ? $r['overall_grade'] : 'F');
    $cve   = isset($r['cve_matches']) ? intval($r['cve_matches']) : 0;
    if ($pro) {
        $combined = (isset($r['grade_scope']) && $r['grade_scope'] === 'combined');
        echo '<div class="bs-card" style="border-left:4px solid #16a34a;">';
        echo '<strong style="color:#15803d;">BadgerScan Pro is active.</strong> ';
        if ($combined) {
            echo 'The <strong>combined inside + outside grade</strong> above matches your '
               . '<a href="' . esc_url($account) . '" target="_blank" rel="noopener noreferrer">dashboard</a>, '
               . 'where you will also find the full report, the specific CVEs, and your history.';
        } else {
            echo 'The grade above is your inside view. Your <strong>combined inside + outside grade</strong>, '
               . 'the specific CVEs, and your history are in your '
               . '<a href="' . esc_url($account) . '" target="_blank" rel="noopener noreferrer">dashboard</a> '
               . '(the outside scan finishes there a moment after this one).';
        }
        echo '</div>';
        return;
    }
    if ($cve > 0) {
        $head = 'You have ' . $cve . ' known vulnerabilit' . ($cve === 1 ? 'y' : 'ies') . '. Pro shows you exactly which, and how to fix each one.';
    } elseif (in_array($grade, array('C', 'D', 'F'), true)) {
        $head = 'Your grade can drop overnight when a new CVE lands. Pro emails you the moment it does, and tells you exactly what to patch.';
    } else {
        $head = 'Stay clean: Pro watches every day and alerts you the moment this changes.';
    }
    echo '<div class="bs-card" style="border-left:4px solid #e8651e;">';
    echo '<strong>' . esc_html($head) . '</strong>';
    echo '<ul style="margin:8px 0 10px 18px;list-style:disc;color:#50596b;">'
       . '<li><strong>Your combined grade + full report:</strong> the outside view of your site (DNS, email, TLS, headers, exposed files) combined with this inside view into one grade, as a branded PDF you can keep or hand to a client.</li>'
       . '<li><strong>The specific CVEs</strong> and fixes for your exact plugin, theme, and core versions.</li>'
       . '<li><strong>Email alerts</strong> the moment your grade drops or a new CVE hits a version you run.</li>'
       . '<li><strong>Full scan history</strong> in your dashboard, so you can see the trend rather than one snapshot.</li>'
       . '</ul>';
    echo '<em style="color:#50596b;">C$10/mo per site.</em><br>';
    echo '<a class="bs-btn" style="margin-top:10px;" href="' . esc_url($account) . '" target="_blank" rel="noopener noreferrer">Get the full report &rarr;</a>';
    echo '</div>';
}

/** Connect / save panel, shown UNDER the result (peak intent). When connected, shows status + disconnect;
 *  otherwise the connect-key field that saves this report to the account and unlocks Pro. `$key_failed` is
 *  true when a key IS saved but the backend didn't recognize it on the last scan — show the re-enter form,
 *  not a false "connected". */
function badgerscan_render_connect($account, $key_failed = false, $saved_email = '', $at_cap = false, $site_limit = 0, $why = '') {
    $key = get_option('badgerscan_connect_key', '');
    echo '<div class="bs-card">';
    if ($at_cap) {
        // The key IS valid, but the account already covers its allotted sites, so this NEW site wasn't saved.
        // Say so plainly (an honest "at your limit"), not the misleading "key not recognized" / false "connected".
        $limit = $site_limit > 0 ? $site_limit : 2;
        echo '<strong style="color:#b45309;">Your account is at its ' . esc_html($limit) . '-site limit.</strong>';
        echo '<p style="color:#50596b;font-size:13px;margin:6px 0 0;max-width:560px;">Your connect key is valid, but '
           . 'this scan was <strong>not</strong> saved to your dashboard because your plan already covers '
           . esc_html($limit) . ' sites. Remove a site from your dashboard to free a slot, then run the scan again. '
           . '<a href="' . esc_url($account) . '" target="_blank" rel="noopener noreferrer">Manage your sites &rarr;</a></p>';
    } elseif ($key && !$key_failed) {
        echo '<strong style="color:#15803d;">This site is connected.</strong> Your scans save to your '
           . '<a href="' . esc_url($account) . '" target="_blank" rel="noopener noreferrer">dashboard</a>.';
        // Name the account it saved to (the service masks it, e.g. n***@example.com). If this isn't the
        // account whose dashboard you're viewing, the key belongs to a DIFFERENT account.
        if ($saved_email !== '') {
            echo '<p style="margin:6px 0 0;font-size:12px;color:#50596b;">Saving to <strong>' . esc_html($saved_email)
               . '</strong>. If that isn&rsquo;t the account you log into, get this site&rsquo;s key from that account instead.</p>';
        }
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '" style="margin-top:8px;">';
        wp_nonce_field('badgerscan_scan');
        echo '<input type="hidden" name="action" value="badgerscan_scan">';
        echo '<label style="font-size:12px;color:#666;"><input type="checkbox" name="badgerscan_disconnect" value="1"> Disconnect this site</label> ';
        echo '<button type="submit" class="bs-btn" style="background:#7a8597;font-size:12px;padding:6px 14px;">Apply</button>';
        echo '</form>';
    } else {
        if ($key_failed && $why === 'other_site') {
            echo '<strong style="color:#b91c1c;">That connect key is for a different site.</strong>';
            echo '<p style="color:#50596b;font-size:13px;margin:6px 0 12px;max-width:560px;">This scan ran but did '
               . '<strong>not</strong> save to your dashboard. Each site has its own key: find this site in your '
               . 'dashboard (or add it), press New key, and paste that key below. '
               . '<a href="' . esc_url($account) . '" target="_blank" rel="noopener noreferrer">Open your account &rarr;</a></p>';
        } elseif ($key_failed && $why === 'legacy_new') {
            echo '<strong style="color:#b45309;">Add this site in your dashboard to get its key.</strong>';
            echo '<p style="color:#50596b;font-size:13px;margin:6px 0 12px;max-width:560px;">This scan ran but did '
               . '<strong>not</strong> save. The key you used is your old account-wide key, which keeps working for '
               . 'sites already connected with it but cannot add a new one. Add this site in your dashboard, then '
               . 'paste the key it shows you below. '
               . '<a href="' . esc_url($account) . '" target="_blank" rel="noopener noreferrer">Open your account &rarr;</a></p>';
        } elseif ($key_failed) {
            echo '<strong style="color:#b91c1c;">That connect key wasn&rsquo;t recognized.</strong>';
            echo '<p style="color:#50596b;font-size:13px;margin:6px 0 12px;max-width:560px;">This scan ran but did '
               . '<strong>not</strong> save to your dashboard. Open your account, copy the key again (use the Copy '
               . 'button so there are no stray spaces), and paste it below. '
               . '<a href="' . esc_url($account) . '" target="_blank" rel="noopener noreferrer">Open your account &rarr;</a></p>';
        } else {
            echo '<strong>See your full inside + outside grade</strong>';
            echo '<p style="color:#50596b;font-size:13px;margin:6px 0 8px;max-width:560px;">Connect your BadgerScan account to '
               . 'save this report and unlock your <strong>combined inside + outside grade</strong>, the specific CVEs for your '
               . 'versions, email alerts, and your full history. Add this site in your dashboard to get its connect '
               . 'key, then paste it here. '
               . '<a href="' . esc_url($account) . '" target="_blank" rel="noopener noreferrer">Connect your account &rarr;</a></p>';
            echo '<p style="color:#8a93a3;font-size:12px;margin:0 0 12px;max-width:560px;"><em>C$10/mo per site.</em></p>';
        }
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
        wp_nonce_field('badgerscan_scan');
        echo '<input type="hidden" name="action" value="badgerscan_scan">';
        echo '<p style="margin:0 0 10px;max-width:420px;"><input type="text" name="connect_key" placeholder="bss_&hellip;" class="regular-text" style="width:100%;" required></p>';
        echo '<p style="margin:0;"><button type="submit" class="bs-btn">Connect &amp; save</button></p>';
        // Connecting runs a scan; submitting IS the consent (recorded server-side so the daily scan is covered).
        echo '<p style="margin:9px 0 0;font-size:12px;color:#8a93a3;max-width:520px;">By connecting you agree to '
           . 'send the read-only scan data described above to the BadgerScan service, now and on the automatic '
           . 'daily scan, unless you have switched automatic contact off above.</p>';
        echo '</form>';
    }
    echo '</div>';
}
