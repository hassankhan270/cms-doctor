<?php
/**
 * Plugin Name: CMS Guardian Connector
 * Description: Read-only diagnostics for CMS Guardian AI. Performs no changes to the site.
 * Version: 0.2.0
 * Requires at least: 6.0
 * Requires PHP: 7.4
 * License: MIT
 */

defined( 'ABSPATH' ) || exit;

add_action( 'rest_api_init', function () {
	register_rest_route( 'cms-guardian/v1', '/diagnostics', array(
		'methods'             => WP_REST_Server::READABLE,
		'callback'            => 'cms_guardian_diagnostics',
		'permission_callback' => function () {
			return current_user_can( 'manage_options' );
		},
	) );
} );

function cms_guardian_diagnostics() {
	$key   = 'cms_guardian_rate_' . get_current_user_id();
	$count = (int) get_transient( $key );
	if ( $count >= 30 ) {
		return new WP_Error( 'cms_guardian_rate_limited', 'Too many requests.', array( 'status' => 429 ) );
	}
	set_transient( $key, $count + 1, MINUTE_IN_SECONDS );
	cms_guardian_log( 'diagnostics' );

	require_once ABSPATH . 'wp-admin/includes/update.php';

	// Uses WordPress's cached update checks; does not force a new one.
	$core_update = null;
	foreach ( (array) get_core_updates() as $update ) {
		if ( isset( $update->response ) && 'upgrade' === $update->response ) {
			$core_update = $update->current;
			break;
		}
	}
	$plugin_updates = array();
	foreach ( get_plugin_updates() as $file => $data ) {
		$plugin_updates[] = array(
			'plugin'     => preg_replace( '/\.php$/', '', $file ),
			'newVersion' => $data->update->new_version,
		);
	}

	return array(
		'wordpressVersion'    => get_bloginfo( 'version' ),
		'coreUpdate'          => $core_update,
		'phpVersion'          => PHP_VERSION,
		'debug'               => defined( 'WP_DEBUG' ) && WP_DEBUG,
		'debugDisplay'        => defined( 'WP_DEBUG_DISPLAY' ) && WP_DEBUG_DISPLAY,
		'fileEditingDisabled' => defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT,
		'pluginUpdates'       => $plugin_updates,
		'database'            => cms_guardian_database(),
	);
}

/** Counts and sizes only. No option values or content leave the site. */
function cms_guardian_database() {
	global $wpdb;

	return array(
		'autoloadBytes'     => (int) $wpdb->get_var( "SELECT SUM(LENGTH(option_value)) FROM {$wpdb->options} WHERE autoload IN ('yes','on','auto-on','auto')" ),
		'revisions'         => (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type = 'revision'" ),
		'expiredTransients' => (int) $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE %s AND option_value < %d",
				$wpdb->esc_like( '_transient_timeout_' ) . '%',
				time()
			)
		),
		'objectCache'       => (bool) wp_using_ext_object_cache(),
		'defaultPrefix'     => 'wp_' === $wpdb->prefix,
	);
}

/** Keeps the last 100 operations. */
function cms_guardian_log( $action ) {
	$log   = (array) get_option( 'cms_guardian_log', array() );
	$log[] = array( 'at' => gmdate( 'c' ), 'user' => get_current_user_id(), 'action' => $action );
	update_option( 'cms_guardian_log', array_slice( $log, -100 ), false );
}

register_uninstall_hook( __FILE__, 'cms_guardian_uninstall' );
function cms_guardian_uninstall() {
	delete_option( 'cms_guardian_log' );
}
