
# vulnerabilities

This service provides information about the Vulnerabilities that affect services deployed on the platform.

It only provides information for services deployed in the following environments: Production, ExternalTest, Staging and QA.

## V2 ingestion

V2 is an isolated, transactional ingestion path. It is disabled by default. When enabled, the v2 consumer reads slug creation events from its own SQS queue. The existing V1 schedulers and endpoints are unchanged.

### Data model

V2 separates scanner observations from service workflow decisions:

* Xray findings provide scanner evidence.
* Global vulnerability details are stored independently from deployment evidence.
* Application-version evidence records the component, imported-by data and scanner observation.
* Service-level occurrences own workflow State, Priority and SLA.
* Scan metadata, publication receipts and technical/workflow history are persisted separately.

The V2 MongoDB collections are:

| Collection | Purpose |
| --- | --- |
| `vulnerabilities_v2` | Global vulnerability details |
| `vulnerability_occurrences_v2` | Service/application-version evidence |
| `service_occurrences_v2` | Service-level State, Priority and SLA |
| `scan_records_v2` | Last successful scan |
| `scan_attempts_v2` | Run identity, generation, fingerprint and receipt |
| `vulnerability_history_v2` | Technical vulnerability history |
| `occurrence_history_v2` | Workflow and occurrence history |

### Ingestion flow

```text
Ingestion trigger
  -> admit runId
  -> request Xray vulnerability report
  -> poll and download
  -> verify artefact coverage
  -> validate/map findings
  -> obtain dependency evidence
  -> publish to MongoDB transactionally
  -> clean up temporary Xray report
```

The separate v2 slug consumer starts only when both `aws.sqs.enabled` and `v2.ingestion.enabled` are true. With v2 ingestion disabled the v2 queue URL can be absent.

### SLA calculation

The v2 SLA policy applies the CVSS baseline and elevates urgency when KEV membership or EPSS above 0.1 coincides with known service exposure. Unscored findings without an applicable uplift are discretionary. Initial publication calculates priority and the SLA from Xray CVSS and stored exploit signals and exposure. A missing or conflicting stored exposure classification is treated as unknown. Successful slug scans look up current exposure after publication and reconcile affected occurrences. Enable `scheduler.epss.enabled` to refresh both exploit feeds and `scheduler.v2-sla.enabled` to refresh public routes and update time-based SLA status. Internet exposure combines public frontend routes and approved API Platform publications in production and external test. An unavailable source leaves the previous exposure classification in place.

CVSS, EPSS and KEV changes recalculate priority and SLA across affected services in the same transaction as the signal and workflow history updates. A priority increase clears a Risk Accepted decision and resumes its SLA. Other decisions and priority decreases preserve the workflow state and pause.

Occurrence decisions pause or resume the timer through the v2 workflow service. Recalculation can change the remaining balance during a pause. The workflow service writes changes and breaches to occurrence history. Enable the SLA refresh scheduler to expire no-fix decisions after seven days and detect breaches between data updates.

### Current limitations

* V2 uses the Xray report’s completion status, artefact count and exported row count to check scan coverage. It relies on that report-level signal for the requested artefact revision.
* Imported-by evidence comes from the compile dependency graph. Findings without a matching parent are published with no imported-by evidence.
* Slug creation events trigger V2 scans. There is no scheduled V2 Xray rescan. The EPSS/KEV and SLA schedulers refresh enrichment and SLA status.
* There is no V2 HTTP endpoint for updating an occurrence decision or manually pausing, resuming or resetting an SLA.

### Running tests

Unit tests can be run with:

```bash
sbt compile
sbt "testOnly *IngestionProvidersSpec *ScanPublicationFingerprintSpec"
```

Mongo-backed integration tests require a local transaction-capable MongoDB replica set:

```bash
sbt "it/testOnly *ScanPublisherISpec"
sbt "it/testOnly *VulnerabilityIngestionISpec"
sbt compile test it/test
```

# How the data gets updated

## Collections

There are 3 collections:

* **`assessments`:** contains AppSec's assessment of each unqiue vulnerability, and whether it requires further action/investigation. Updated manually via `connect-mongo` Nix command in `platops-infrastructure`.
* **`rawReports`:** Xray report of a slug. Each report has flags that are updated when a slug is deployed into a new environment or the latest version
* **`vulnerabilityAge`:** Stores when a vulnerability was first detected per service
* **`vulnerabilityTimeline`:** Point in time summaries, updated by a timeline scheduler. The data is used in Catalogue to graph trend on a weekly basis.

## Scheduler

A re-scan scheduler runs every `scheduler.rescan.interval`. Processing a stale reports (before `scheduler.rescan.stale-report`) for a service version that is either deployed or the latest.

## End-to-end Xray process

* For each report:
  * A payload will be generated to create a Vulnerabilities report in the Xray UI
  * Check if the report is ready for download from Xray
  * Attempt to download the zipped report if its ready to download & contains data
  * Delete the report from Xray (as it can only store 100 reports at any one time.)
  * unzip the report - each report is given a `generatedDate` field upon being parsed by the model.
  * Insert the report into the rawReports collection
  * If, after `maxRetries` attempts to generate a report and wait for it to be ready, the report is still not ready to be downloaded. This indicates an issue on the Xray side, so the process will quit with an exception, and retry in 3 hours time.

## Manually triggered re-scan

A re-scan of all services that are `latest` or deployed in an environment can be manually triggered via the `POST   /vulnerabilities/admin/rescan` endpoint.

## Testing

# Test external source - EPSS and KEV
The EPSS is scores for vulnerabilities that are used to determine the likelihood of exploitation. The KEV is a list of known exploited vulnerabilities.
To test the services download of these external sources a test-only endpoint can be used locally.
```
GET localhost:8057/test-only/vuln-updates?limit=100&offset=0
```
This will give a summary with a sample of the updated likelihood score / percentile from EPSS and whether the vulnerability is in the KEV list.
Limit and offset can be used to page through the results, if not specified the default is 100 and 0 respectively.


### License

This code is open source software licensed under the [Apache 2.0 License]("http://www.apache.org/licenses/LICENSE-2.0.html").
