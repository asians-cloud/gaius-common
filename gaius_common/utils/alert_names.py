"""Every alert the Gaius services send, by a fixed name.

The name is what staff rules and grouping work on, so the wording of a message can
change freely. Never rename or reuse a name: stored alerts and rules refer to it.

No Django or Celery imports here, so anything can read the list.
"""

from enum import Enum
from typing import NamedTuple


class AlertName(str, Enum):
    # Any service
    APP_ERROR = "app.error"
    APP_CRITICAL = "app.critical"
    TGBOT_REPLY = "tgbot.reply"

    # plan
    PAYMENT_DEPOSIT_RECEIVED = "payment.deposit_received"
    PAYMENT_UNKNOWN_DEPOSIT = "payment.unknown_deposit"
    PAYMENT_UNKNOWN_TRANSACTION = "payment.unknown_transaction"
    PAYMENT_TOPUP_PAID = "payment.topup_paid"
    PAYMENT_AMOUNT_CHANGED = "payment.amount_changed"
    SUBSCRIPTION_PAID = "subscription.paid"
    SUBSCRIPTION_RENEWED = "subscription.renewed"
    SUBSCRIPTION_ADDON_PAID = "subscription.addon_paid"
    SUBSCRIPTION_OVERDUE = "subscription.overdue"
    SUBSCRIPTION_OVERDUE_SOON = "subscription.overdue_soon"
    DEPLOY_REQUESTED = "deploy.requested"
    GENEVA_MISMATCH = "geneva.mismatch"
    GEOBLOCK_MISMATCH = "geoblock.mismatch"
    GEOBLOCK_ORPHANS_FOUND = "geoblock.orphans_found"
    GEOBLOCK_ORPHANS_NONE = "geoblock.orphans_none"

    # domain
    DOMAIN_CREATED = "domain.created"
    DOMAIN_UPDATED = "domain.updated"
    DOMAIN_DELETED = "domain.deleted"
    DOMAIN_PAUSED_CLEANUP = "domain.paused_cleanup"
    TRAFFIC_QUOTA_EXCEEDED = "traffic.quota_exceeded"
    TRAFFIC_QUOTA_NEAR = "traffic.quota_near"
    REPORT_TRAFFIC_TODAY = "report.traffic_today"
    REPORT_TRAFFIC_MONTH = "report.traffic_month"
    REPORT_TOP_FREE_USERS = "report.top_free_users"
    SPIDER_WHITELIST_SYNCED = "security.spider_whitelist"
    VPN_ABUSE = "security.vpn_abuse"

    # cert
    CERT_ISSUED = "cert.issued"
    CERT_UPLOADED = "cert.uploaded"
    CERT_BATCH_UPLOADED = "cert.batch_uploaded"
    CERT_UPLOAD_REPLACED = "cert.upload_replaced"
    CERT_CHALLENGE_BLOCKED = "cert.challenge_blocked"
    CERT_EXPIRING = "cert.expiring"
    CERT_SYSTEM_EXPIRING = "cert.system_expiring"
    CERT_RENEW_STARTED = "cert.renew_started"
    CERT_RENEW_FAILED = "cert.renew_failed"
    CERT_RENEW_REPORT = "cert.renew_report"
    CERT_STORE_AUDIT = "cert.store_audit"

    # route
    ATTACK_POLICY_SWITCHED = "attack.policy_switched"
    ATTACK_BLACKHOLE_RELEASED = "attack.blackhole_released"

    # monitoring
    CLUSTER_UNHEALTHY = "cluster.unhealthy"
    CLUSTER_DOWN = "cluster.down"
    NODE_IPS_CREATED = "node.ips_created"
    NODE_IPS_DELETED = "node.ips_deleted"
    NODE_IPS_CLEARED = "node.ips_cleared"

    # pusher
    PORT_PUSH_SUCCEEDED = "port.push_succeeded"
    PORT_PUSH_FAILED = "port.push_failed"
    PORT_DRIFT = "port.drift"
    PORT_KONG_NOT_LISTENING = "port.kong_not_listening"
    CACHE_CLEANED = "cache.cleaned"
    CACHE_CLEAN_FAILED = "cache.clean_failed"

    # messagebus
    HOST_ALARM = "host.alarm"
    WEBHOOK_RELAY = "webhook.relay"
    ATTACK_L7 = "attack.l7"
    ATTACK_FAKEWALL = "attack.fakewall"
    ATTACK_SNI = "attack.sni"
    UPSTREAM_TIMEOUT = "upstream.timeout"
    UPSTREAM_425 = "upstream.425"
    UPSTREAM_425_DIGEST = "upstream.425_digest"
    NK_TRAFFIC_WARNING = "nk.traffic_warning"
    NK_TRAFFIC_EMERGENCY = "nk.traffic_emergency"
    CS_EXPORT_NOTICE = "cs_export.notice"
    ES_HOST_DISK_FULL = "es.host_disk_full"
    ES_HOST_MEMORY = "es.host_memory"
    ES_HOST_LOAD = "es.host_load"
    ES_HOST_SILENT = "es.host_silent"
    ES_DBLESS_SYNC_FAILED = "es.dbless_sync_failed"
    ES_DBLESS_BAD_CONFIG = "es.dbless_bad_config"
    ES_DBLESS_STALE = "es.dbless_stale"
    ES_CONNECTION_REFUSED = "es.connection_refused"
    ES_HEALTH = "es.health"
    ES_OTHER = "es.other"

    # vigil
    VIGIL_MONITOR_DOWN = "vigil.monitor_down"
    VIGIL_MONITOR_DEGRADED = "vigil.monitor_degraded"
    VIGIL_IP_SWITCH = "vigil.ip_switch"
    VIGIL_FINDING = "vigil.finding"
    VIGIL_CLOUD_SPIKE = "vigil.cloud_spike"
    VIGIL_HTTP_5XX_SURGE = "vigil.http_5xx_surge"
    VIGIL_CROWDSEC_SPIKE = "vigil.crowdsec_spike"
    VIGIL_SYN_FLOOD = "vigil.syn_flood"
    VIGIL_DISK_FILLING = "vigil.disk_filling"
    VIGIL_L4_MITIGATION = "vigil.l4_mitigation"
    VIGIL_L7_RULE = "vigil.l7_rule"
    VIGIL_SURGE = "vigil.surge"
    VIGIL_INFRA_CHANGE = "vigil.infra_change"
    VIGIL_FLEET_REPORT = "vigil.fleet_report"
    VIGIL_SEO_BLOCK = "vigil.seo_block"

    # Edge nodes and Kong, through domain's HTTP ingest
    CROWDSEC_BAN = "crowdsec.ban"
    CROWDSEC_UNBAN = "crowdsec.unban"
    CROWDSEC_REAPER = "crowdsec.reaper"
    CROWDSEC_NODE_REGISTRATION = "crowdsec.node_registration"


class AlertSpec(NamedTuple):
    title: str
    # action (someone has to do something), watch (keep an eye on it) or info.
    level: str
    # Which forum topic it goes to by default: an attribute of telegram.Topic, lower case.
    topic: str
    # What to do, in one line.
    hint: str
    # A condition that a later "resolved" alert ends, not a one-off event.
    lasting: bool = False


_NOTHING = "Nothing to do."
N = AlertName

SPECS = {
    N.APP_ERROR: AlertSpec(
        "Application error",
        "watch",
        "app_errors",
        "Read the traceback; open a ticket if it repeats.",
    ),
    N.APP_CRITICAL: AlertSpec(
        "Critical application error",
        "action",
        "critical_errors",
        "Check the service now; a request or task failed badly.",
    ),
    N.TGBOT_REPLY: AlertSpec("Bot command reply", "info", "tools", _NOTHING),
    N.PAYMENT_DEPOSIT_RECEIVED: AlertSpec(
        "Deposit received", "info", "payments", _NOTHING
    ),
    N.PAYMENT_UNKNOWN_DEPOSIT: AlertSpec(
        "Deposit with no matching transaction",
        "action",
        "payments",
        "Find who paid and credit them by hand.",
    ),
    N.PAYMENT_UNKNOWN_TRANSACTION: AlertSpec(
        "Unknown kind of transaction paid",
        "action",
        "payments",
        "Check the transaction in admin and apply it by hand.",
    ),
    N.PAYMENT_TOPUP_PAID: AlertSpec("Top-up paid", "info", "payments", _NOTHING),
    N.PAYMENT_AMOUNT_CHANGED: AlertSpec(
        "Amount due changed",
        "watch",
        "payments",
        "Tell the client the new amount before they pay.",
    ),
    N.SUBSCRIPTION_PAID: AlertSpec(
        "Subscription paid",
        "watch",
        "payments",
        "Check the service is active and tell the client.",
    ),
    N.SUBSCRIPTION_RENEWED: AlertSpec(
        "Subscription renewed", "info", "payments", _NOTHING
    ),
    N.SUBSCRIPTION_ADDON_PAID: AlertSpec(
        "Add-on paid",
        "watch",
        "payments",
        "Check the extra domains or traffic are applied.",
    ),
    N.SUBSCRIPTION_OVERDUE: AlertSpec(
        "Subscription overdue",
        "action",
        "payments",
        "Contact the client about payment.",
    ),
    N.SUBSCRIPTION_OVERDUE_SOON: AlertSpec(
        "Subscription due in 3 days", "watch", "payments", "Remind the client."
    ),
    N.DEPLOY_REQUESTED: AlertSpec("Deploy notice", "info", "payments", _NOTHING),
    N.GENEVA_MISMATCH: AlertSpec(
        "Geneva not running where plan expects it",
        "watch",
        "sa_operations",
        "Push Geneva to the listed clusters or switch it off in plan.",
    ),
    N.GEOBLOCK_MISMATCH: AlertSpec(
        "Geo-block differs from plan",
        "watch",
        "sa_operations",
        "Push the geo-block again to the listed clusters.",
    ),
    N.GEOBLOCK_ORPHANS_FOUND: AlertSpec(
        "Geo-block on clusters with no subscription",
        "watch",
        "sa_operations",
        "Review and remove the leftover settings.",
    ),
    N.GEOBLOCK_ORPHANS_NONE: AlertSpec(
        "No leftover geo-blocks", "info", "sa_operations", _NOTHING
    ),
    N.DOMAIN_CREATED: AlertSpec("Domain added", "info", "user", _NOTHING),
    N.DOMAIN_UPDATED: AlertSpec("Domain changed", "info", "user", _NOTHING),
    N.DOMAIN_DELETED: AlertSpec("Domain removed", "info", "user", _NOTHING),
    N.DOMAIN_PAUSED_CLEANUP: AlertSpec(
        "Paused domain cleanup",
        "info",
        "user",
        "Read the counts; check if it was aborted.",
    ),
    N.TRAFFIC_QUOTA_EXCEEDED: AlertSpec(
        "Traffic quota exceeded", "watch", "user", "Sales: offer an upgrade or add-on."
    ),
    N.TRAFFIC_QUOTA_NEAR: AlertSpec(
        "Traffic quota almost used", "watch", "user", "Sales: warn the client."
    ),
    N.REPORT_TRAFFIC_TODAY: AlertSpec("Top domains today", "info", "user", _NOTHING),
    N.REPORT_TRAFFIC_MONTH: AlertSpec(
        "Top domains this month", "info", "user", _NOTHING
    ),
    N.REPORT_TOP_FREE_USERS: AlertSpec("Top free users", "info", "user", _NOTHING),
    N.SPIDER_WHITELIST_SYNCED: AlertSpec(
        "Spider whitelist synced", "info", "protection_monitor", _NOTHING
    ),
    N.VPN_ABUSE: AlertSpec(
        "Free account used for VPN",
        "watch",
        "user",
        "Check the domain and contact or pause the account.",
    ),
    N.CERT_ISSUED: AlertSpec("Certificate issued", "info", "user", _NOTHING),
    N.CERT_UPLOADED: AlertSpec("Certificate uploaded", "info", "user", _NOTHING),
    N.CERT_BATCH_UPLOADED: AlertSpec(
        "Certificates uploaded in a batch",
        "info",
        "user",
        "Check the failed ones, if any.",
    ),
    N.CERT_UPLOAD_REPLACED: AlertSpec(
        "Uploaded certificate replaced",
        "info",
        "certificates",
        "Tell the client their certificate is now renewed for them.",
    ),
    N.CERT_CHALLENGE_BLOCKED: AlertSpec(
        "Certificate challenge blocked",
        "action",
        "user",
        "Open /.well-known/acme-challenge: check geo-blocks and DNS.",
    ),
    N.CERT_EXPIRING: AlertSpec(
        "Certificate about to expire",
        "action",
        "certificates",
        "Check DNS and re-issue, or ask the client for a new certificate.",
    ),
    N.CERT_SYSTEM_EXPIRING: AlertSpec(
        "Our own certificate about to expire",
        "action",
        "emergency",
        "Renew it by hand before it expires.",
    ),
    N.CERT_RENEW_STARTED: AlertSpec(
        "System domain renewal started", "info", "certificates", _NOTHING
    ),
    N.CERT_RENEW_FAILED: AlertSpec(
        "Certificate renewal failed",
        "action",
        "certificates",
        "Read the error and re-issue.",
    ),
    N.CERT_RENEW_REPORT: AlertSpec(
        "Renewal run finished", "info", "certificates", "Check the failed count."
    ),
    N.CERT_STORE_AUDIT: AlertSpec(
        "Certificate store audit",
        "info",
        "certificates",
        "Check near-expiry and error counts.",
    ),
    N.ATTACK_POLICY_SWITCHED: AlertSpec(
        "Routing switched because of an attack",
        "watch",
        "emergency",
        "Check the site is reachable and the attack is absorbed.",
    ),
    N.ATTACK_BLACKHOLE_RELEASED: AlertSpec(
        "Released from blackhole", "info", "emergency", "Check the site answers."
    ),
    N.CLUSTER_UNHEALTHY: AlertSpec(
        "Cluster nodes unhealthy", "watch", "attack_monitor", "Check the listed nodes."
    ),
    N.CLUSTER_DOWN: AlertSpec(
        "Cluster almost fully down",
        "action",
        "emergency",
        "Move traffic or replace the IPs now.",
    ),
    N.NODE_IPS_CREATED: AlertSpec("New node IPs", "info", "attack_monitor", _NOTHING),
    N.NODE_IPS_DELETED: AlertSpec(
        "Old node IPs deleted", "info", "attack_monitor", _NOTHING
    ),
    N.NODE_IPS_CLEARED: AlertSpec(
        "Old node IPs cleared", "info", "attack_monitor", _NOTHING
    ),
    N.PORT_PUSH_SUCCEEDED: AlertSpec("Ports pushed", "info", "user", _NOTHING),
    N.PORT_PUSH_FAILED: AlertSpec(
        "Port push failed",
        "action",
        "user",
        "Read the failed task and push the ports again.",
    ),
    N.PORT_DRIFT: AlertSpec(
        "Ports were missing from the load balancer",
        "watch",
        "user",
        "Push the firewall again so older IPs get the ports.",
    ),
    N.PORT_KONG_NOT_LISTENING: AlertSpec(
        "Gateway not listening on custom ports",
        "action",
        "user",
        "Run open-ports or push the firewall again.",
    ),
    N.CACHE_CLEANED: AlertSpec("Cache cleared", "info", "user", _NOTHING),
    N.CACHE_CLEAN_FAILED: AlertSpec(
        "Cache clear failed",
        "watch",
        "user",
        "Read the failed task and clear it again.",
    ),
    N.HOST_ALARM: AlertSpec(
        "Cloud host alarm",
        "action",
        "emergency",
        "Check the host and warn the affected clients.",
        True,
    ),
    N.WEBHOOK_RELAY: AlertSpec(
        "Message from a webhook", "watch", "emergency", "Read the message."
    ),
    N.ATTACK_L7: AlertSpec(
        "Layer 7 attack",
        "watch",
        "emergency",
        "Check mitigation is holding and the origin is fine.",
        True,
    ),
    N.ATTACK_FAKEWALL: AlertSpec(
        "FakeWall2 triggered",
        "watch",
        "protection_monitor",
        "Check the domain is reachable for real visitors.",
        True,
    ),
    N.ATTACK_SNI: AlertSpec(
        "SNI attack", "watch", "attack_monitor", "Watch the node load.", True
    ),
    N.UPSTREAM_TIMEOUT: AlertSpec(
        "Origin timing out",
        "watch",
        "protection_monitor",
        "Tell the client their origin is slow or down.",
        True,
    ),
    N.UPSTREAM_425: AlertSpec(
        "425 errors",
        "watch",
        "protection_monitor",
        "Check the domain's TLS early data and DNS.",
        True,
    ),
    N.UPSTREAM_425_DIGEST: AlertSpec(
        "425 errors that were held back", "info", "protection_monitor", _NOTHING
    ),
    N.NK_TRAFFIC_WARNING: AlertSpec(
        "NK host sending a lot of traffic",
        "watch",
        "host_info",
        "Keep an eye on the host.",
        True,
    ),
    N.NK_TRAFFIC_EMERGENCY: AlertSpec(
        "NK host traffic emergency",
        "action",
        "ncck_monitor",
        "Confirm traffic moved to other hosts and find the domain causing it.",
        True,
    ),
    N.CS_EXPORT_NOTICE: AlertSpec(
        "Customer service export problem",
        "watch",
        "app_errors",
        "Check the export run.",
    ),
    N.ES_HOST_DISK_FULL: AlertSpec(
        "Host disk nearly full",
        "action",
        "emergency",
        "Free space or recycle the node.",
        True,
    ),
    N.ES_HOST_MEMORY: AlertSpec(
        "Host memory exhausted",
        "action",
        "emergency",
        "Find the process using memory; restart or resize.",
        True,
    ),
    N.ES_HOST_LOAD: AlertSpec(
        "Host load high",
        "watch",
        "emergency",
        "Check what the host is busy with.",
        True,
    ),
    N.ES_HOST_SILENT: AlertSpec(
        "Host stopped reporting",
        "action",
        "emergency",
        "Check the host is up and its metrics agent runs.",
        True,
    ),
    N.ES_DBLESS_SYNC_FAILED: AlertSpec(
        "Gateway config sync failed",
        "action",
        "emergency",
        "Align plugin and Kong versions between control and data plane.",
        True,
    ),
    N.ES_DBLESS_BAD_CONFIG: AlertSpec(
        "Node rejected gateway config",
        "action",
        "emergency",
        "Read the error; fix the config or the node's plugins.",
        True,
    ),
    N.ES_DBLESS_STALE: AlertSpec(
        "Gateway config not up to date",
        "watch",
        "emergency",
        "Check the node still syncs.",
        True,
    ),
    N.ES_CONNECTION_REFUSED: AlertSpec(
        "Many refused connections",
        "watch",
        "emergency",
        "Check the origins and the node's gateway.",
        True,
    ),
    N.ES_HEALTH: AlertSpec(
        "Search cluster health check", "info", "emergency", _NOTHING
    ),
    N.ES_OTHER: AlertSpec(
        "Log monitoring alert", "watch", "emergency", "Read the message.", True
    ),
    N.VIGIL_MONITOR_DOWN: AlertSpec(
        "Monitor down",
        "action",
        "emergency",
        "Check the port rule, firewall and gateway on the target.",
        True,
    ),
    N.VIGIL_MONITOR_DEGRADED: AlertSpec(
        "Monitor degraded", "watch", "host_info", "Some locations fail; watch it.", True
    ),
    N.VIGIL_IP_SWITCH: AlertSpec(
        "IP replacement",
        "action",
        "emergency",
        "Check what was done to the IP and that traffic recovered.",
        True,
    ),
    N.VIGIL_FINDING: AlertSpec(
        "Health finding", "watch", "emergency", "Read the finding and its decision."
    ),
    N.VIGIL_CLOUD_SPIKE: AlertSpec(
        "Cloud traffic spike",
        "info",
        "host_info",
        "Usually mitigated by itself; watch the host.",
        True,
    ),
    N.VIGIL_HTTP_5XX_SURGE: AlertSpec(
        "5xx surge",
        "watch",
        "upstream_monitor",
        "Check the origin and the gateway logs.",
    ),
    N.VIGIL_CROWDSEC_SPIKE: AlertSpec(
        "CrowdSec ban spike",
        "watch",
        "crowdsec_bans",
        "Check for an attack or a false positive.",
    ),
    N.VIGIL_SYN_FLOOD: AlertSpec(
        "SYN flood", "watch", "attack_monitor", "Watch the node."
    ),
    N.VIGIL_DISK_FILLING: AlertSpec(
        "Edge disk filling", "action", "emergency", "Free space or recycle the node."
    ),
    N.VIGIL_L4_MITIGATION: AlertSpec(
        "L4 attack mitigation", "watch", "emergency", "Check the drain and recovery."
    ),
    N.VIGIL_L7_RULE: AlertSpec(
        "L7 block rule change",
        "watch",
        "emergency",
        "Check real visitors are not blocked.",
    ),
    N.VIGIL_SURGE: AlertSpec(
        "Surge capacity change",
        "watch",
        "emergency",
        "Check the extra nodes come up or are released.",
    ),
    N.VIGIL_INFRA_CHANGE: AlertSpec(
        "Monitored IPs changed",
        "info",
        "sa_operations",
        "Check the change was expected.",
    ),
    N.VIGIL_FLEET_REPORT: AlertSpec(
        "Fleet latency report",
        "info",
        "sa_operations",
        "Nothing to do.",
    ),
    N.VIGIL_SEO_BLOCK: AlertSpec(
        "SEO scraper sweep",
        "info",
        "crowdsec_bans",
        "Nothing to do.",
    ),
    N.CROWDSEC_BAN: AlertSpec("IP banned", "info", "crowdsec_bans", _NOTHING),
    N.CROWDSEC_UNBAN: AlertSpec("IP unbanned", "info", "crowdsec_bans", _NOTHING),
    N.CROWDSEC_REAPER: AlertSpec("CrowdSec cleanup", "info", "crowdsec_bans", _NOTHING),
    N.CROWDSEC_NODE_REGISTRATION: AlertSpec(
        "CrowdSec node registration failed",
        "watch",
        "crowdsec_bans",
        "Check the node can reach the CrowdSec server, then register it again.",
    ),
}

del N
