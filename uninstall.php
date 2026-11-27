<?php
/**
 * Fired by WordPress when this plugin is DELETED. Remove everything we stored so the connect key (a
 * bearer secret that authenticates this site to a BadgerScan account) and the consent flag don't
 * linger in the database or in backups after the plugin is gone.
 */
if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit; // Only ever run as a genuine uninstall.
}

/** Remove everything this plugin stored on ONE site. */
function badgerscan_uninstall_site() {
    global $wpdb;
    delete_option('badgerscan_connect_key');
    delete_option('badgerscan_consent');
    delete_option('badgerscan_auto_daily');
    delete_option('badgerscan_db_ver');
    delete_option('badgerscan_consent_network');
    delete_option('badgerscan_last_queued_scan');
    delete_transient('badgerscan_cron_result');
    // register_deactivation_hook only fires in the deactivating site's context, so on a network every other
    // site would keep a recurring cron entry with no callback behind it. This loop already runs per site.
    wp_clear_scheduled_hook('badgerscan_daily_scan');
    wp_clear_scheduled_hook('badgerscan_poll_rescan');
    // Per-user result transients (badgerscan_result_<uid>) live in the options table and there is no core
    // API to delete transients by prefix. Prepared with esc_like even though the patterns are literals, so
    // the query needs no explanation to anyone reading it.
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- no core API deletes transients by prefix; uninstall-only, caching is moot.
    $wpdb->query($wpdb->prepare(
        "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
        $wpdb->esc_like('_transient_badgerscan_result_') . '%',
        $wpdb->esc_like('_transient_timeout_badgerscan_result_') . '%'
    ));
}

// On a network, uninstall.php runs once but the connect key is a bearer secret stored PER SITE, so clearing
// only the current one would leave it behind on every other site in the network.
if (is_multisite()) {
    foreach (get_sites(array('fields' => 'ids', 'number' => 0)) as $blog_id) {
        switch_to_blog($blog_id);
        badgerscan_uninstall_site();
        restore_current_blog();
    }
} else {
    badgerscan_uninstall_site();
}
