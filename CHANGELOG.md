# Changelog

## microsoft-security 0.8.0 (2026-12-12)

**Added**
- microsoft-security: the capabilities manifest knows the seven data sources the framework's triage
  playbooks added (`AI gateway logs`, `CI/CD audit logs`, `Cloud data-plane access logs`,
  `HR leaver records`, `Network device logs`, `Network flow or workload runtime telemetry`,
  `Software composition analysis`). The integration provides none of them, so a binding reports
  each as unavailable.
- microsoft-security: `activity_records(..., object_ids=[...])` searches the audit log for the
  records on the objects named (`objectIdFilters`), alone or with the people named. A SharePoint
  or OneDrive file is named by its URL as the records write it, unencoded (the service matched
  none of an encoded URL's records), and a trailing `*` matches a prefix. Used to find who moved
  or copied the files a DLP rule matched, which the match record does not say: it names the
  file's last editor.

- microsoft-security: the capability class `endpoint.antivirus_scan`, served by
  `defender_run_av_scan` and bound where the endpoint API answers and the tenant granted
  `Machine.Scan`. The scan is started and the call returns before it ends: what it finds arrives
  as detections. The class names no phase: an investigation and a cleanup both ask for a scan.

**Changed**
- microsoft-security: the inbox-rule operations declare `MailboxSettings.Read` (list, get) and
  `MailboxSettings.ReadWrite` (delete, create), which are the permissions Microsoft's reference
  names for a mailbox's message rules. They declared `Mail.Read` and `Mail.ReadWrite`, the
  permissions on the mail itself, which the reference does not list for these calls and which
  nothing here needs. `containment.remove_inbox_rule` is bound on `MailboxSettings.ReadWrite`: a
  tenant that granted `Mail.ReadWrite` for it grants the new permission instead and can withdraw
  the old one. Taken from the reference; not yet measured on a tenant.

**Fixed**
- microsoft-security: an alert's raising activity is no longer read as a repeat when an
  `AlertUpdated` record of the same second names the same activity and the search returns it
  first. A DLP alert writes its first match both ways, so its first activity came back as a repeat.

## microsoft-security 0.7.0 (2026-11-06)

**Added**
- microsoft-security: `sign_ins_between(start, end)` reads every interactive sign-in of a window
  from the Graph v1.0 sign-in log, page by page (1,000 a page), up to 50,000, and says when a
  window held more (`truncated`). The bounds are ISO 8601 timestamps with a zone, sent to Graph in
  UTC; anything else is refused before a request is sent. `list_sign_ins` stays the agent's
  one-page tool.
- microsoft-security: `entra_id_plan()` answers `"P2"`, `"P1"` or None: the highest Entra ID plan
  the tenant has in use, read from `subscribedSkus` whatever product brings it. A plan counts when
  its subscription is active (enabled, or in its grace period), has seats assigned and has the plan
  provisioned. It is matched on the plan's id: Business Premium also carries `AAD_SMB`, which is
  not P1. The pure part, `identity_logs.entra_id_plan(skus)`, is importable on its own.
- microsoft-security: `sign_in_records(start, end)` searches the audit log for the interactive
  sign-in records (`azureActiveDirectoryStsLogon`) of a window, on the existing search lifecycle.
  It is the sign-in source where Entra ID P1 is missing, and it carries the session id
  (`DeviceProperties.SessionId`) that the v1.0 sign-in log does not.
- microsoft-security: `merge_incidents` (`defender_merge_incidents`) merges two incidents or more
  through Graph v1.0 `mergeIncidents`, with a comment and Defender's correlation reasons. Defender
  chooses the incident that remains; the result names it and the ones closed into it. An incident
  merged already is merged at its master. It runs under `SecurityIncident.ReadWrite.All`: the
  `SecurityData.Manage.All` that Microsoft's reference names is not offered by Entra ID.

**Changed**
- microsoft-security: the evidence rows carry what Graph says of an entity that they dropped (#48).
  A consumer shows the rows to a model or a check, so a field missing from them could not be
  reasoned from anywhere downstream.
  - Files, process images and parent images: who published, signed and issued them
    (`publisher`, `signer`, `issuer`). A parent image also keeps its path, size and hashes
    (`parent_path`, `parent_size`, `parent_sha1`, `parent_sha256`).
  - Registry values: their type (`value_type`). Graph sends the data of some text values as bytes
    in hex (`43-00-3A-00-…`); for a string, an expandable string or a multi-string, `value_text`
    now holds it decoded, and `value_data` keeps it as sent.
  - Every evidence type: `remediation_status_details` and `tags`.
  - Devices: addresses, OS version and build, sensor health, onboarding and antivirus state,
    device group, NetBIOS domain, cloud provider and resource, and resource accesses. A device
    without a DNS name is named by its host name in its DNS domain, where it was named by its id.
  - Accounts: display name, tenant and resource accesses (`user_display_name`, `user_tenant_id`,
    `user_resource_access_events`). IP addresses: their location and stream. Mailboxes: their
    display name and own UPN; an account UPN that differs is kept as `account_upn`.
  - The properties still left out are named in the module's docstring with the reason: `md5`,
    `sha256Ac`, `activeDirectoryObjectGuid`, `rbacGroupId`, `vmId`, `subscriptionId`, an item's
    `createdDateTime`, and `hostName` and `dnsDomain` where the device has a DNS name.
- microsoft-security: one entity cited by several alerts keeps what each alert says of it (#48).
  The merged row kept the first alert's value of every field. It still does, and where the alerts
  differ on the entity's verdict, remediation status and its details, detection status, roles or
  detailed roles, `by_alert` gives each alert's values of those fields. Tags are unioned.
- microsoft-security: a test changes each property Graph's `$metadata` declares for the evidence
  types, one at a time, and fails when the rows don't change and the docstring doesn't name it.

## abuseipdb 0.1.1 (2026-10-22)

**Fixed**
- The checks' quota and the blacklist downloads' quota are kept apart. AbuseIPDB counts each
  endpoint on its own (on the Basic plan 10,000 checks and 100 downloads a day), but the client kept
  only the last answer's figures, so a blacklist sync made `quota` read as the downloads left.
  `quota` is now the checks' quota, read only from checks, and `blacklist_quota` the downloads',
  read only from downloads.

## abuseipdb 0.1.0 (2026-10-20)

**Added**
- `clients/abuseipdb` (`zerosoc-abuseipdb` 0.1.0), a typed client for hosts that call AbuseIPDB from
  code (#44). Agents keep using AbuseIPDB's own MCP server, adopted in the coverage registry.
  - `check` sends one bare public address only and answers the score, reports and distinct
    reporters, report counts per category, country, network operator, usage type, and the Tor and
    allowlist flags. It never returns a report comment.
  - Answers are cached for an hour, the plan's quota is read off every answer, and failures are
    neutral codes with no service text.
  - `sync_blacklist` writes the blacklist whole into a local `BlacklistStore`, and `lookup` matches
    it with no request. A failed sync keeps the last good copy.

**Changed**
- The workspace names no member: `make sync` installs every client and server, and the type,
  security and test targets cover every `src/` and `tests/`, so a new client is a directory (#44).

## microsoft-security 0.6.0 (2026-10-14)

**Changed**
- `defender_list_incidents` pages (#38). It returned at most 50 incidents with no way to read on,
  so a 90-day retrospective sweep bound to it stopped at 50 without saying so. It now takes `skip`
  and answers `value`, `skip`, `top`, `returned`, `hasMore`, `nextSkip` and `truncated`; a sweep
  reads on with `skip = nextSkip` until `hasMore` is false. `nextSkip` is the service's own
  position (the next link's `$skip`, or the position of the first incident not returned), so a
  caller does not drift by counting what it was given. The listing asks for one incident more than
  it returns, so a full page is not read as the end: measured on a live tenant, the service sends
  no next link for a request that sets `$top`, and refuses a `$top` above 50, where the listing asks
  for the next incident alone. It follows a short page's next link to fill `top`, at
  most `MAX_INCIDENT_PAGES` pages: where the service offers more but no position past the
  request's, `truncated` is true, `hasMore` false and a `note` says the listing is incomplete, so
  asking again is never invited. The listing always sends an order: `createdDateTime desc` by
  default, and `createdDateTime` as the last key of an order the caller names. On a live tenant the
  service's own order put two incidents merged in the same instant one way round for a request
  with `$top` alone and the other way round for one that added `$skip`, so a sweep of 50 a page
  read one twice and missed the other; ordered by creation time, every sweep read each of the 86
  incidents once. Incidents created in the same instant could still straddle two pages, so a sweep
  drops an incident it has already seen. The parameters it had are unchanged; the raw
  `@odata.nextLink` is no longer passed through, and a call without `orderby` now sends one.
- `Transport.collected`: the pages of a collection with the link that fetched each, the link reading
  stopped before, and whether it stopped at a page ceiling. `Transport.collect` wraps it and takes
  the same optional ceiling (`max_pages`); its existing callers keep none.
- The capability probe records the device and email hunting tables as unavailable, with the reason,
  when they hold no rows and the licence that writes them is not declared (#38). On a Microsoft 365
  Business Premium tenant with onboarded devices and mail, hunting answers and the directory,
  vulnerability-management and alert tables hold rows, while `DeviceInfo`, the `Device*Events`
  tables, the `Email*` tables and `UrlClickEvents` hold none: Defender for Business and Defender
  for Office 365 Plan 1 do not write them. The probe reported them `empty`, which reads as activity
  that did not happen. They are now in `TABLE_ENTITLEMENTS`, on `endpoint_p2` and a new
  `office365_p2`: with nothing declared such a table is `undeclared` (the API cannot tell a missing
  licence from no source reporting), stated absent it is `unlicensed`, and the binding falls back
  where it can (`telemetry.endpoint` to alert evidence) with the reason in its notes. With the
  licence declared an empty device or email table stays `empty`, a gap: only a table written when
  its feature acts (`ACTING_TABLES`, the attack disruption table) answers with no rows
  (`entitled_no_rows`).
- Entitlements come in families (`ENTITLEMENT_FAMILIES`), each with a tier that states Plan 2
  absent: `endpoint_p2` and `endpoint_p1`, `office365_p2` and `office365_p1`. A declaration speaks
  only for the families it names an id of, so a deployment that declared `endpoint_p2` alone leaves
  the email tables undeclared rather than stated unlicensed; an empty declaration still states that
  the tenant has none. A Business Premium tenant declares `endpoint_p1,office365_p1`. An unknown id
  is refused: the client raises `ValueError` naming the known ids, and the server stops at
  startup.

**Fixed**
- `sameConnection` keeps one job's records together (#38). It grouped records on the raw server
  name, build suffix included, with no time bound: the build suffix can change in the middle of one
  job, which split the job and undercounted it, and the same address and port hours later counted
  as the same connection. `connection_groups` documents the key: record type (as text, trimmed),
  actor (whitespace collapsed, case folded), server without its build suffix, client address with
  its port, and a record more than `CONNECTION_GAP_SECONDS` (`ACTIVITY_SLACK_SECONDS`, 300) after
  the previous one of its group starts a new group. The record type stays in the key: the
  connection fields are each workload's own and are only known to mean one connection on the
  Exchange admin records a job writes. A record is found in its connection by its `Id` or by the
  search's own id. The rule's test
  vector ships in the package, `same_connection.vector.json` (`CONNECTION_VECTOR`), for a consumer
  that keeps its own copy of the rule.
- `entityCount` is described as what it is (#38): the length of the de-duplicated evidence list,
  built with the identity rule of the skills' `evidence_inventory.py`, a reproduction of the
  portal's count that matched it on one incident checked by hand. The tool description and the
  evidence module said it equals the portal's count and is the number to reconcile; passed back as
  the source's count it compares the list with its own length, so it is not an independent check
  of the extraction.

## microsoft-security 0.5.1 (2026-10-13)

**Added**
- `AlertActivity.same_connection` and `same_connection_count`: the other records of the same type,
  actor, server (`OriginatingServer`) and client connection (`ClientIP` with its port) that the
  same alert search returned, oldest first, at most `SAME_REQUEST_LIMIT`. Exchange Online can run
  one provisioning job with a request per command: on a run read in a test tenant, 70 commands
  carried 70 different `RequestId` values, and all 70 came over one connection to one server. The
  connection is what still ties such a job together. Empty when the record names no server or its
  client address carries no port. Both fields are in `as_json` (`sameConnection`,
  `sameConnectionCount`).

## microsoft-security 0.5.0 (2026-10-13)

**Added**
- `activity_records`: the data plane of an activity search. It searches the activity record types of
  a window, by the people named (all where none is), waits for the search and reads every record
  (`ActivitySearch.records`, each record's `auditData`, up to `RECORD_LIMIT`). Each search stays in
  the tenant's search list and counts against its daily allowance, so a caller keeps its own budget.
  `alert_policy_alerts` and it share one search-wait-read core.
- `AlertSearch.activities`: every activity record (`auditData`) the alert search returned, of the
  types searched beside the alert records, in the order read. A caller that keeps what bears on its
  own cases (the records that name a case's entities) reads it from the same search rather than
  starting another, which would take minutes and count against the tenant's search budget. The
  alert records are not included: they are the alerts.
- `AlertActivity.same_request` and `same_request_count` (#30): the other records of the activity's
  request that the same alert search returned, oldest first, at most `SAME_REQUEST_LIMIT` (100).
  Every command of one Exchange job carries its `RequestId`; a service provisioning an
  organization runs dozens under one. An alert on one step of such a job (a FullAccess grant to a
  system mailbox, an audit configuration write) reads very differently with the rest of the job
  beside it, and the alert search already held those records: no second search is needed. Both
  fields are in `as_json` (`sameRequest`, `sameRequestCount`).

**Fixed**
- The capability probe now completes on a tenant whose unified audit logging is off. The audit log
  search answers such a tenant with an HTTP 400 (`AuditingDisabledTenant`), which the probe read as
  an outage, so it never completed. A caller that waits for a complete probe before reading the
  tenant never started reading its incidents. The check is now `unlicensed`, the status of a
  refusal that only the tenant's admin can lift, and the binding says that unified audit logging is
  off.

## microsoft-security 0.4.0 (2026-10-05)

**Changed**
- **Renamed to `microsoft-security`.** The integration covers more than Defender XDR: Defender for
  Endpoint, Entra ID and, through the audit log search, Microsoft Purview Audit. The packages are
  now `zerosoc-microsoft-security` (import `zerosoc_microsoft_security`, command
  `zerosoc-microsoft-security`) and `zerosoc-mcp-microsoft-security` (import
  `zerosoc_mcp_microsoft_security`, command `mcp-microsoft-security`), in
  `clients/microsoft-security` and `servers/microsoft-security`; `DefenderClient` is
  `MicrosoftSecurityClient`; the MCP server announces itself as `zerosoc-microsoft-security`; release
  tags are `microsoft-security-v*`. Unchanged: the tool names, the `DEFENDER_*` environment
  variables, `DefenderApiError`, and the integration id `defender-xdr` in the capabilities manifest
  and the binding (`mcp:defender-xdr/<tool>`, `defender-xdr:<operation>`), on which bindings,
  conformance corpora and the skills' source profile are keyed. Earlier entries below keep the old
  names.

**Fixed**
- `alert_policy_alerts` no longer loses a repeat activity, nor points a user report at a record
  that does not exist (#22). On Defender for Office 365 Plan 1 a second activity matching a policy
  within its 15-minute window updates the existing alert instead of raising one, and the only trace
  of it is the `AlertUpdated` record's pointer to the new audit record; the alert kept only its
  first. A user report's `AlertTriggered` points to the entity's submission entry, not to an audit
  record. `AlertPolicyAlert.activities` now lists every activity the alert matched, one per audit
  record its `AlertTriggered` and `AlertUpdated` records point to: the raising one first, then the
  repeats (`repeat=True`), each with the time of its pointer and the record itself when the search
  returned it. A user report's first pointer stands for the `UserSubmission` record whose
  `SubmissionId` its entity names, so a report has one raising activity whichever of its records
  are searchable yet, and never a false repeat. The search also asks for the record types those
  pointers name (`azureActiveDirectory`, `exchangeAdmin`, `mailSubmission`), so an Exchange admin
  alert's activity, with the mailbox and the grantee, arrives in the same search;
  `activity_types=()` searches the alert records alone. Mailbox-item and file activity
  (`exchangeItem`, SharePoint, OneDrive) is not searched, for its volume: an alert on it names the
  record without reading it. `RECORD_LIMIT` counts records of every type and rises to 20,000. The
  README states the measured delays (records searchable 8 to 21 minutes after the activity) and a
  search cadence within the tenant's daily budget.

**Added**
- The Microsoft 365 unified audit log, through Microsoft Graph audit log search. Four read tools
  (`audit_start_search`, `audit_get_search`, `audit_list_search_records`, `audit_list_searches`)
  run a search and read what it found. For programs, `DefenderClient.alert_policy_alerts(start,
  end)` runs one search on the `securityComplianceAlerts` record type, waits for it and folds the
  `AlertTriggered`, `AlertEntityGenerated` and `AlertUpdated` records into one typed
  `AlertPolicyAlert` per alert id: policy name and id, severity, status, the audited operation that
  matched, the actor, the time of the activity, the entities. This is where the alerts of Office 365
  alert policies are found on a tenant whose Defender for Office 365 licence is Plan 1, where they
  never reach the alert stream (#8). It needs `AuditLogsQuery.Read.All` and unified audit logging
  on; with auditing off the client raises `AuditingDisabledError`, and with the permission missing
  the 403 names it. A search cannot be deleted (the service answers 405 to `DELETE`), so each one
  stays in the tenant's audit search list; the README says so. The capability probe gains a
  `graph.audit_search` check, which proves the permission and not that auditing is on, so no data
  source is bound on it. Measured on a Business Premium test tenant: a custom activity alert was
  raised 85 seconds after the activity, its records were searchable 9 to 15 minutes later, and a
  search took 91 seconds end to end. The records name the actor, not the target:
  `DefenderClient.activity_behind(alert)` reads, for an Entra ID operation, the directory audit
  events of the same operation by the same actor within five minutes of the activity, which carry
  the target (the user who received a role, and the role); for other workloads it answers an empty
  list rather than start a second search.
- `entra_list_directory_roles` lists the directory roles in use in the tenant and who holds each
  one, so a consumer can tell privileged accounts from the directory's own role assignments. Each
  role carries its id, display name and `roleTemplateId`; each member its `@odata.type` (user,
  service principal or group), id, `userPrincipalName`, `displayName` and `userType`, with a
  property the member's type does not have set to null. The members are read from each role and
  paged to the end, not expanded on the role list: an expansion of directory objects stops at
  twenty members with no next link and cannot select `userType`, so it would cut a large role
  silently. Each role is cut at `top` members (default 100, max 1000) and says so in
  `hasMoreMembers`. It needs `RoleManagement.Read.Directory`, which `Directory.Read.All` grants
  too; a member is described in full only where the app may also read its type (`User.Read.All`
  for an account), and otherwise comes back with its type and id alone.

## defender-xdr 0.3.8 (2026-09-27)

Everything below was on `main` after 0.3.7 under the same version number: the identity and mailbox containment of PR #15 and the probe binding and disruption events of PR #16. A pin, a manifest and a published package that all said `0.3.7` named three different trees, so this release gives them a number and a tag; the server README installs it.

**Added**
- `defender_get_disruption_events` reads the `DisruptionAndResponseEvents` hunting table for a time
  window, for one device or one account, newest first and bounded, so what automatic attack
  disruption did is read without anyone writing the query. The table records the outcomes of a
  containment (blocked logons, blocked file and RPC access, disconnected sessions, policy
  applications) and never the containment itself, so an empty answer says that it is not evidence
  that nothing was contained, names the portal's Action center as the record of the action, and
  carries what the deployment declared about the entitlement that writes the table. No API returns
  the disruption actions themselves: the machine-action types are the manual ones, alert evidence
  carries the automated investigation's state, and the incident carries a tag. The check was made
  against the vendor's current reference pages before this was written.
- Each entry of `probe.manual_checks` carries the tool that automates it, the status of the check
  behind it, and `required`: whether the portal must be read by hand regardless. For attack
  disruption that is whenever the table holds no rows and the deployment did not state the feature
  absent, because then nothing readable says whether it acted. The check was previously reported as
  `automated` on a declared entitlement with an empty table, which read as "nothing to do".
- A data source may name the checks it needs all of (`all_of`) beside the ones any of which
  suffice (`any_of`).
- Identity and mailbox containment, the three response actions an incident that reaches an account
  needs and the reads that decide them: `entra_revoke_sign_in_sessions`, `entra_disable_account`
  with `entra_enable_account` as its rollback, and `mailbox_delete_inbox_rule` with
  `mailbox_create_inbox_rule` as its rollback, beside `entra_list_users`, `entra_get_user`,
  `mailbox_list_inbox_rules` and `mailbox_get_inbox_rule`. Each action is reversible or recoverable
  — the sessions come back by signing in, the account by being enabled, the rule by being put back
  from what was read — which is what lets one run under an approval rather than a change window.
  Removal destroys an inbox rule and the service keeps no copy, so the surface reads a rule before
  anything deletes one and restores exactly what it read, minus the fields the service owns.
  All five actions are behind `DEFENDER_MCP_ALLOW_ACTIONS`, the rollbacks included.
- The capability classes `containment.suspend_sessions`, `containment.disable_account` and
  `containment.remove_inbox_rule`, each bound only where the directory answers *and* the tenant
  granted a permission that acts: `User.RevokeSessions.All` or `User.ReadWrite.All`,
  `User.EnableDisableAccount.All` or `User.ReadWrite.All`, `Mail.ReadWrite`. The probe asks the
  directory one bounded question (`api:graph.users`), so a tenant whose app registration reads
  security data and nothing else binds none of them and says which permission is missing.
- `update_incident` writes `severity`, `resolvingComment` and `description` alongside the status,
  classification and determination it already wrote. All three are documented as writable and none
  carried a documented limit; these were measured against a live incident — a ladder of lengths,
  each write read back, so a value stored short is told apart from one stored whole. An executor
  that resolves an incident can now leave the record agreeing with itself in one write: the
  severity it decided, why it classified as it did, and an account a reader sees without leaving
  the incident page.

**Changed**
- The binding names the source profile of this technology under `source_profiles`
  (`zerosoc-defender-xdr/source_profile.json`) and no longer carries `alert_type_map`. The skills
  moved the alert-type rules into the source profile and retired the field, and the name the
  binding now carries is one the skills' loader resolves beside the binding or beside the installed
  skills, so a freshly probed deployment reads its alert-type rules with nothing copied by hand.
  The `alert_type_map` field named a file the probe never emitted.

**Fixed**
- "Threat-intel / reputation enrichment (hash, IP, domain)" was reported unavailable although
  `malware.repository` was bound to `defender_get_file_info`, which answers for a hash. It is now
  available where the endpoint API answers and `File.Read.All` is granted, with a note that it is
  file reputation by hash only and that address and domain reputation are not covered, so a
  consumer neither reports a gap the deployment does not have nor expects a verdict on an address.
- `resolvingComment` past 30,000 characters is refused rather than sent. The API answers 200 and
  keeps the first 30,000, so a caller was told the write succeeded and lost the tail without
  anything saying so. `description` has no bound worth stating — a megabyte is accepted and read
  back whole — and is a whole-value replace over the product's own text, which its description now
  says.

## defender-xdr 0.3.7 (2026-09-21)

**Added**
- `DefenderClient.incident_record(id)`: the **data plane** of an incident — the master after the
  merge chain, with every alert, in one `$expand=alerts` whose own paging is followed once. No
  `top`, no `skip`, no summary: a reader that maps an incident to a record needs all of it, at one
  instant, and is not billed by the token. It is not an MCP tool; the agent's surface is unchanged.

**Fixed**
- The walk of the alert expansion was bounded only by the number of alerts read, which stops it
  only while each page carries some: a page answering with none and still offering a next link was
  followed forever. The walk now stops at `MAX_ALERT_PAGES` as well, and reports it as it reports
  the alert ceiling.

**Changed**
- `defender_get_incident_alerts` and `defender_get_incident_evidence` page and summarize *that*
  record instead of expanding the incident again. A reader that paged a 60-alert incident fifty at
  a time previously paid one complete expansion per page, and two pages could disagree because they
  were two reads of a live incident. One API call is still implemented once: the agent-plane
  operation calls the data-plane method rather than reimplementing it.

## defender-xdr 0.3.6 (2026-09-18)

First release from the public repository.

**Fixed**
- The server's dependency on the tool client named `0.3.4` while both packages were `0.3.5`, so a
  real install of the server could not resolve. The workspace lockfile pins the client as an
  editable path and never saw the mismatch; `make ci` now regenerates the capabilities manifest and
  fails on any difference, which is the check that was missing.
- The documented `uvx` command built the server subdirectory alone, which then looked for the tool
  client on an index that does not carry it. Both commands now name the client with `--with`, and CI
  runs the exact command the README prints.

## defender-xdr 0.3.5 (2026-09-17)

**Changed**
- An encoded command whose decoding is itself an encoded command is decoded again, up to **five
  rounds**. Process rows carry `decode_rounds` when more than one layer was removed and
  `decode_capped` when the command was still encoded after the fifth, and `defender_decode_command`
  returns `rounds`, `layers` and `capped` beside the decoding. The layers are a fact for the method
  to weigh: one hides the command from a reader, each further one is a deliberate choice, and a
  command still encoded after five rounds is chasing the reader's time rather than hiding anything.
  Checked on a test incident: 3 of its 25 commands are double-encoded.
- A later round accepts only a payload that names the flag. A bare base64 payload is still accepted
  from the caller, but a decoded word that merely looks like base64 is no longer "decoded" again
  into nonsense.

## defender-xdr 0.3.4 (2026-09-17)

Checked on a test tenant with full endpoint telemetry: the probe binds `telemetry.endpoint`,
`telemetry.network` and `siem.search` to the hunting tool and marks the endpoint sources available;
all 30 processes of a test incident's evidence were found in the raw telemetry by PID and UTC
creation time.

**Changed**
- `defender_run_hunting_query` tells the agent that the sensor records no creation event for some
  processes, which then appear only as the initiating process of other events (5 of 30 on the test
  incident), and to match a process by PID together with its creation time.

## defender-xdr 0.3.3 (2026-09-17)

The evidence inventory reconciles with the portal, checked on a test incident of 32 alerts and 143
evidence rows against the portal's evidence list and its process export: 37 items, the same on
every type, the 20 process rows identical one by one.

**Changed**
- A row of the inventory is the source's own evidence item. Identity is exact: every identifying
  field must be equal, and a missing hash is a difference. No looser rule reproduces the portal. It
  is the identity of the ZeroSOC skills' `evidence_inventory.py`, so the count is the same at both
  layers.
- Reverts the merging added in 0.3.0 (rows lacking a hash; users, mailboxes and devices by any shared
  identifier) and in 0.3.1 (processes by device, PID and creation time; paths without their volume).
  Each made the count fall short of the portal, and merging two rows of one process hid one of two
  different verdicts.
- Rows of one process are linked instead: they share `instance`, `sameProcess` groups them with
  their names and verdicts, and `processInstanceCount` is the number of real processes.

## defender-xdr 0.3.2 (2026-09-17)

Found by probing a second test tenant: every permission granted, the endpoint service inactive.

**Changed**
- The probe reports a refusal that no permission would lift as `unlicensed` ("Account mode is
  inactive", "No Tvm license", "doesn't have premium license"), apart from `forbidden`, which now
  means a missing or unconsented permission only. The binding's notes say "is not licensed in this
  tenant".

## defender-xdr 0.3.1 (2026-09-17)

Found by running the evidence inventory against a test tenant.

**Fixed**
- A process is identified by its device, PID and creation time. The source writes the same folder as
  an NT device path (`\Device\HarddiskVolume2\...`) in one alert and as a drive path (`C:\...`) in
  the next, which counted one process twice.
- A process that one alert reports without its image file is merged with its named twin and takes
  its name.
- Files compare their paths without the volume prefix, for the same reason.

## defender-xdr 0.3.0 (2026-09-17)

The Defender XDR integration is now two parts for one technology: a typed **tool client**
(`clients/defender-xdr`, Python) and the **MCP server** (`servers/defender-xdr`) as a thin wrapper over
it. Every MCP tool is one client operation; the server holds no API code.

**Breaking**
- The server is a Python package (`zerosoc-mcp-defender-xdr`, command `mcp-defender-xdr`, run with
  `uvx` or pip) and replaces the Node.js package. Tool names are unchanged.
- Tool parameters are `snake_case` (`incident_id`, `machine_id`, `summary_only`, ...).
- `defender_get_live_response_result` takes `action_id` and `command_index` (the documented call).

**Added**
- `defender_get_incident_evidence`: the full evidence inventory of an incident, one row per entity,
  de-duplicated, joined to its device, with the count to reconcile against the portal.
- `defender_get_capabilities` and `zerosoc-defender-xdr probe`: the capability probe, which writes a
  ZeroSOC capability binding file for what the tenant exposes.
- `defender_resolve_incident`; incident comments and updates follow a merged incident to its master.
- `defender_decode_command` and `defender_to_utc`: deterministic helpers.
- `entra_list_sign_ins` and `entra_list_directory_audits`.
- `capabilities.manifest.json`, generated from the code.
- MCP tool annotations (read-only, destructive); retry on throttling (a write is never sent twice);
  every collection bounded, by the client where the API returns it whole.
- The server probes the tenant as it starts.

**Fixed**
- Identifiers are encoded as URL path segments.
- `defender_find_machines_by_tag`, `defender_upload_library_file`, `defender_get_device_health` and
  `defender_export_antivirus_health` make the documented API calls.
- List tools that had no ceiling now have one.

**Removed**
- Editor configuration that pointed at a local path.
