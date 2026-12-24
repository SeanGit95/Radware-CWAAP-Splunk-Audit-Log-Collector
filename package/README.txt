Radware CWAAP Audit Log Collector for Splunk
============================================

Collects the audit log of a Radware Cloud account through the Radware Cloud API
(https://api.radwarecloud.app) and indexes one JSON event per record,
sourcetype radware:cwaap:audit.

An input collects one of two logs. The ID you enter decides which.

  Unified Account ID            The portal audit log, complete: console logins
  (recommended, from 1.1.0)     and logouts, failed logins, user invitations,
                                API key creation, change and deletion, service
                                and account creation, and the configuration
                                changes made in Application Protection and the
                                other services. This is the log of the portal's
                                Audit Logs page.

  Application Protection ID     The Application Protection activity log only:
  only (as in 1.0.0)            configuration and policy changes made in
                                Application Protection. It holds no logins and
                                no API key changes.

Every record of the Application Protection activity log is also in the portal
audit log. One input with the Unified Account ID is enough.

This add-on collects the audit log only. Every other CWAAP log type (WAF and
Web DDoS security events, access logs, bot events) is delivered by CWAAP Log
Exporter to Amazon S3, Azure Blob Storage or SFTP and should be brought into
Splunk from there.

Configuration
-------------
1. In the Radware Cloud portal create an API key under Accounts > API Keys.
   Under "Account ID Details" note the Unified Account ID (24 characters, such
   as 0123456789abcdef01234567).
2. In Splunk open the add-on, Inputs > Create New Input, and enter a name, the
   Unified Account ID, the API key and the target index. Leave Application
   Protection ID empty.
3. "Initial look-back (minutes)" is the history collected on the first run only
   (default 1440 = one day; 43200 = 30 days). Later runs continue from where
   the last run stopped.
4. "Maximum catch-up (minutes)" limits how far back the input catches up after
   an outage of the collector (default one day).
5. Proxy (HTTP, SOCKS4, SOCKS5, optional authentication, remote DNS) and log
   level are under Configuration.

To collect the Application Protection activity log only, as 1.0.0 did, leave
Unified Account ID empty and enter the Application Protection ID (a UUID). That
log serves at most 100 days of history.

The add-on log is $SPLUNK_HOME/var/log/splunk/ta_radware_cwaap_audit_collector_cwaap_audit.log
(search: index=_internal source=*ta_radware_cwaap_audit_collector*).

Upgrade from 1.0.0
------------------
Install 1.1.0 over 1.0.0. Existing inputs keep collecting the Application
Protection activity log exactly as before; nothing changes until you edit them.

To collect the complete audit log with an existing input: edit the input, set
"Initial look-back (minutes)" to the history you want (for example 43200 for
30 days of logins), enter the Unified Account ID and save. From its next run
the input reads the portal audit log. That first run collects the whole
look-back period. Application Protection changes of that period which 1.0.0
already indexed are indexed once more, in the portal format; the two formats
are told apart by the source field (see Fields).

Fields
------
Events are indexed as JSON, one API record per event.

Portal audit log, source radware:cwaap:audit:portal. Fields of the record:
_id, modifiedTimestamp, timestamp, serviceType, action, entityTypeAlias,
entityTypeDescription, entityName, entityId, description, userName, address,
countryCode, countryName, userAgent, status, accountName, accountId, type.
Values seen: serviceType SYSTEM (logins, users, accounts), CDDOS (API keys,
entityTypeAlias AccountKey), CWAF (Application Protection), CBOT,
CAPI_SECURITY, CAPI_TESTING, CX_SHIELD; action LOGIN, LOGOUT, SIGNUP, INVITE,
CREATE, UPDATE, DELETE; status COMPLETED, FAILED.
The event time is the record's modifiedTimestamp. The record's own timestamp
field stays in the event.
Not collected: the configuration before and after a change (the API's context
field). It is large and can hold sensitive settings. See the portal's Audit
Logs page for it.

Application Protection activity log, source radware:cwaap:audit. Fields of the
record: userEmail, activityType, processTypeText, status, userIp, userCountry,
userAgent, trackingId, startDate. The event time is startDate.

The same field names work for both logs at search time: user, details, userIP,
country, user_agent, activity, id, event_type. These are also the names used by
the legacy "Radware CWAF Event Collector" (Splunkbase 5281), so existing
searches and dashboards keep working.

Example searches (add index=<your index> in front when that index is not one
of the indexes your role searches by default):
  Console logins:      sourcetype=radware:cwaap:audit action=LOGIN
                       | table _time user userIP country status
  Failed logins:       sourcetype=radware:cwaap:audit action=LOGIN status=FAILED
  API key changes:     sourcetype=radware:cwaap:audit entityTypeAlias=AccountKey
                       | table _time user action details
  Everything by user:  sourcetype=radware:cwaap:audit
                       | stats count by user, serviceType, action

How the portal audit log is collected
-------------------------------------
Each run reads again the last day before the previous run ("reconcile window")
and indexes only what it has not indexed before. A record that the API shows
some time after it happened is therefore still collected; a record that
appears more than one day late is not.

Each record is indexed once. There are two exceptions, and in both the events
have the same id, so "| dedup id" keeps one event per record (the newest):
- The portal changes a record after writing it, for example when an operation
  completes. The record is indexed again with its new content and time.
- The input is stopped in the middle of a run (Splunk restart, checkpoint
  store failure). Up to 200 records can be indexed a second time.

An account with more than 50,000 audit records in one day: the input reads
again only the period of the newest 50,000 records, and logs a warning.

The position of each input is kept in the Splunk KV store. When the KV store
does not work, the input logs "checkpoint store (KV store) unavailable",
indexes nothing, and continues from its saved position once the store works
again.

Migration
---------
From the legacy Radware CWAF Event Collector (Splunkbase 5281, old portal):
create an input here with an initial look-back that covers the period since
the legacy collector last ran, then disable the legacy "user_activity" input.

From the Radware CWAAP Event Collector (Splunkbase 7857) audit log type:
create an input here, then disable or delete the audit input in that add-on,
otherwise the same records are indexed twice. Both add-ons use the same
sourcetype; the search-time field names above are the same.

Where to install
----------------
Single instance: on that instance. Distributed Splunk Enterprise: on the heavy
forwarder (or inputs data manager) that runs modular inputs, and on the search
heads so the sourcetype settings and field aliases apply at search time;
indexers do not need it. Splunk Cloud Platform: install from the app browser
and create the input there, or run the input on a customer-managed heavy
forwarder that sends to the stack. Requires Splunk 9.3 or later (Python 3.9)
and outbound HTTPS to api.radwarecloud.app, directly or through the configured
proxy.

Release notes
-------------
1.1.0
- New: collection of the complete portal audit log (console logins and
  logouts, failed logins, API key changes, user and service changes, and the
  changes made in every service), through the Radware Cloud API endpoint
  /api/sdcc/system/core/analytics/object/auditmessages. Enter the Unified
  Account ID in the input. Events have the source radware:cwaap:audit:portal
  and the sourcetype radware:cwaap:audit.
- Application Protection ID is now optional. An input with only that ID works
  as in 1.0.0.
- The search-time fields user, details, userIP, country, activity and id are
  filled for both logs, also when the Radware CWAAP Event Collector
  (Splunkbase 7857) is installed on the same Splunk.
- A run now stops when the checkpoint store (KV store) cannot be read or
  written, and continues on the next run from the last saved checkpoint. A
  store that could not be read was treated as a first run.
- A rate limit that the API reports as HTTP 400 with code E0000047 is waited
  out and retried, as HTTP 429 is.
- Application Protection activity log: the "gap since checkpoint" warning now
  appears only after a real outage of the collector, not after a period
  without audit records. What is collected is unchanged.
- Upgrade: install over 1.0.0. Inputs, checkpoints, sourcetype and existing
  field names are unchanged.

1.0.0
- Initial release: audit (portal user-activity) log collection through the
  Radware Cloud API. Duplicate-safe checkpoints (newest event time plus the
  ids seen at that time), one-day catch-up slices, retry with back-off on
  HTTP 429 and 5xx, a run stops at the first failed request so no slice is
  skipped, clear logging of authentication errors (401/403) and of the API's
  100-day history limit. Proxy with type, authentication and remote DNS
  resolution. Built on the Splunk UCC framework; Splunk Cloud compatible.

Support
-------
This add-on is provided as-is and is not covered by Radware support contracts.
Questions and issues: support@radware.com
