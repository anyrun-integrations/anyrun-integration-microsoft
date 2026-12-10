# ANY.RUN Sandbox Connector for Microsoft Defender for Endpoint 0.5.4

Analyze Microsoft Defender for Endpoint alert evidence in ANY.RUN Sandbox using
Automatic, Comment or Both. Comment discovery runs once per minute when enabled.
The Function App uses 2048 MB per Flex Consumption instance.

## Deploy from mde-comment-trigger

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fanyrun-integrations%2Fanyrun-integration-microsoft%2Fmde-comment-trigger%2FMicrosoft%2520Defender%2520for%2520Endpoint%2FANYRUN-Sandbox-MDE%2FFunction%2520App%2FANYRUN-Sandbox-MDE-FA.json/createUIDefinitionUri/https%3A%2F%2Fraw.githubusercontent.com%2Fanyrun-integrations%2Fanyrun-integration-microsoft%2Fmde-comment-trigger%2FMicrosoft%2520Defender%2520for%2520Endpoint%2FANYRUN-Sandbox-MDE%2FFunction%2520App%2FcreateUiDefinition.json)

This button uses the `mde-comment-trigger` branch of
`anyrun-integrations/anyrun-integration-microsoft`. The complete connector is
deployed in one operation. Select Automatic, Comment or Both in the wizard.

Deployment files:

- [ARM template](https://raw.githubusercontent.com/anyrun-integrations/anyrun-integration-microsoft/mde-comment-trigger/Microsoft%20Defender%20for%20Endpoint/ANYRUN-Sandbox-MDE/Function%20App/ANYRUN-Sandbox-MDE-FA.json)
- [Deployment UI](https://raw.githubusercontent.com/anyrun-integrations/anyrun-integration-microsoft/mde-comment-trigger/Microsoft%20Defender%20for%20Endpoint/ANYRUN-Sandbox-MDE/Function%20App/createUiDefinition.json)
- [Function package](https://raw.githubusercontent.com/anyrun-integrations/anyrun-integration-microsoft/mde-comment-trigger/Microsoft%20Defender%20for%20Endpoint/ANYRUN-Sandbox-MDE/Function%20App/ANYRUN-Sandbox-MDE-FA.zip)

The referenced files must be uploaded to this branch and readable through their
raw URLs before deployment.

## Repository placement

Place the contents of this folder in the repository's
`Microsoft Defender for Endpoint/ANYRUN-Sandbox-MDE` directory. Keep the Function
ZIP as a regular Git file next to the deployment template.

Generate the deployment link and README button using your repository and branch:

```powershell
$link = ./scripts/New-DeployLink.ps1 `
    -Repository 'anyrun-integrations/anyrun-integration-microsoft' `
    -Ref 'mde-comment-trigger' `
    -RepositoryPath 'Microsoft Defender for Endpoint/ANYRUN-Sandbox-MDE'
$link.DeployUrl
$link.Markdown
```

If this folder's contents are at the repository root, omit RepositoryPath.
The template, UI definition and Function ZIP must be accessible through public
GitHub raw URLs for this deployment method. The button opens the deployment
wizard using `Function App/ANYRUN-Sandbox-MDE-FA.json` and
`Function App/createUiDefinition.json`.

The Function App template deploys the complete connector in one operation,
including the three Logic Apps and associated storage resources. Follow the
wizard to select the launch mode, region, MDE application credentials, ANY.RUN
API key, privacy and IOC import policy. Existing Entra application consent and
MDE Live Response configuration must be completed for file collection.

Application setup and Live Response configuration:
[connector prerequisites](https://github.com/anyrun/anyrun-integration-microsoft/tree/main/Microsoft%20Defender%20for%20Endpoint/ANYRUN-Sandbox-MDE#prerequisites).

## Launch modes

| Mode | Automatic new-alert workflow | Comment discovery and selected-evidence workflow |
|---|---|---|
| Automatic | Enabled | Disabled |
| Comment | Disabled | Enabled |
| Both | Enabled | Enabled |

The deployment wizard defaults to Automatic. Select Comment or Both when
configuring the deployment. Backend HTTP handlers enforce the selected mode.

## How Both works

- A newly created supported MDE AV/EDR alert enters the original automatic workflow.
  The existing evidence/source/platform filters and analysis options still apply.
- Independently, the minute comment-discovery workflow looks for new analyst commands
  in active New/InProgress MDE AV/EDR alerts. `ANYRUN <target>` selects File/Url evidence
  from that alert and starts its saved selected-evidence analysis request.
- A new comment is a separate request. It can analyze evidence already submitted by
  the automatic path and can incur another Sandbox analysis. There is no cross-path
  evidence/hash cache, waiting for automatic completion, or suppression based on an
  existing automatic result. The two jobs may overlap.
- Re-reading the same comment or retrying its saved dispatch retains the same job ID
  and the worker's existing submission checkpoints. This does not provide a global
  exactly-once guarantee for an ambiguous external request.
- Automatic results use the existing automatic message format. Comment requests use
  the compact queued/start/result messages. These can appear in the same alert.
  A result notification is not a new analyst command.
- The deployment shares one Function App, queue, worker and storage. Three Logic Apps
  are enabled in Both: automatic, comment discovery and per-request comment analysis.
  Automatic and comment workflows retain separate editable analysis profiles.

Example: a new alert includes invoice.exe. The automatic workflow analyzes its
supported evidence. A subsequent `ANYRUN invoice.exe` comment requests a separate
analysis of that file; it does not retrieve the earlier automatic result.

## Analyst experience: only the Defender alert UI

In a supported **New / InProgress** MDE AV/EDR alert, add one NEW comment:

```text
ANYRUN invoice.exe
```

Other direct target forms (one target per comment):

```text
ANYRUN "C:\Users\analyst\Downloads\invoice.exe"
ANYRUN <SHA-256>
ANYRUN https://example.com/download
```

The target must match current structured **File/Url evidence of this alert**.
Arbitrary paths or URLs outside evidence are rejected. Ambiguous names produce a
list of matching objects and no analysis. File evidence is revalidated before
queueing and again before collection; collected file hashes are checked when
SHA-256 is available. Resolved/Unknown and non-MDE AV/EDR alerts are excluded from
the comment path. Previously paid tasks can still finish/recover after closure.

`ANYRUN LIST` remains optional. A published catalogue can be used with
`ANYRUN F1 U1` or the existing versioned `ANYRUN SUBMIT K... F1` syntax.
LIST only publishes object choices; it does not create a paid Sandbox job.

## Short manual notifications

For one selected object, the normal notifications are:

```text
ANY.RUN: Queued — invoice.exe.

ANY.RUN: Analysis started — invoice.exe.
https://app.any.run/tasks/<task-uuid>

ANY.RUN: Malicious activity · Score: 100 — invoice.exe.
https://app.any.run/tasks/<task-uuid>
IOC import disabled.
```

Each notification additionally contains a visible 27-character `[AR:...]` marker.
The example omits these opaque tokens for readability. They carry 128 bits of a
deterministic hash for retry reconciliation; full command/job IDs, original command,
exact selected paths/URLs and diagnostic state remain in Azure. These tokens are
deduplication identifiers, not authorization credentials. Existing long markers
and old start/result texts are recognized when an unfinished request is recovered.
Already published comments are not edited or deleted.

There is no immediate "Collecting" message. If collection is still in progress
at least 180 seconds after worker start, a single best-effort notice says:
`ANY.RUN: File collection is taking longer than usual. No action needed.`
This uses worker elapsed time, as before; it is not an exact Live Response timer.
Progress checks remain every 20 seconds, so publication is not precisely at 180s.
The existing stage recheck reduces stale progress but does not make a comment PATCH
atomic with another worker's state change.

Start/result notifications are per analyzed object, while acceptance is per command.
IOC comments and import behavior are preserved; IOCs, errors, LIST and ambiguity
responses can therefore add comments beyond those three. When IOC import is disabled,
the result keeps the short note shown above. Manual errors retain a short reason;
full details and job IDs are in Function logs/status. Evidence matching, sandbox
options, queues, paid-task recovery, author policy and polling intervals are unchanged.
Manual start/result and delayed notifications check existing comments before writing;
this adds a GET on fresh starts/results within the Microsoft API quota. It does not change the automatic path or eliminate all transport races.

**Automatic mode is unchanged**, including its existing long message templates,
IOC comments, original Logic App definition and analysis behavior. In Comment mode,
the short presentation applies to the selected-evidence path.

All identified authors are permitted by default (`commentAllowedAuthors=*`).
Exact UPNs can be supplied as a comma-separated list.
This is application-privileged file collection, not delegated Live Response as
the commenter. AV collection can restore quarantined files and temporarily add
an exclusion, using the unchanged supplied collection scripts. Restrict authors
for customers who do not want every commenter to have this capability.

## Where the customer sees the request in Azure Logic Apps

The deployment creates three Consumption Logic Apps, sharing one Flex Consumption
Function App, the original `anyrun-mde-jobs` queue, status storage and worker.

- `ANYRUN-Sandbox-MDE-<instance>-LA`: original automatic workflow. Its definition,
  filters, analysis options, submission/verdict loops and results are unchanged.
- `ANYRUN-Sandbox-MDE-<instance>-Comments-LA`: minute recurrence. **Discover comment
  commands** shows scanned alerts, cursor, pending/error counts and saved requests.
  LIST/rejection processing is visible here. The poller has no second Function timer.
- `ANYRUN-Sandbox-MDE-<instance>-Comment-Analysis-LA`: one invocation per saved
  analysis request. **Dispatch saved comment request** and **Selected evidence and
  request** show the alert ID, original command/author/time, exact selected evidence,
  job ID and Logic App run reference. The original **Evidence submitted to ANYRUN**
  stage exposes task UUID/link; **ANYRUN verdict received** exposes analysis results.
  Failures are reflected in this run. Defender still receives result comments/IOCs
  according to the existing `defenderIndicatorAction` setting.

The child sends a 200 response after durable dispatch, before waiting for the
analysis. Discovery can then finish its minute run without waiting for a verdict.
Native Workflow actions link the discovery run to child runs. A transient retry or
manual resubmit can create an additional tracking run for the same job; it does
not create a new job ID. Only a NEW analyst comment requests a new manual analysis.
The automatic workflow's original Resubmit behavior is unchanged.

## Durable hand-off and failure behavior

Discovery first saves the explicit selection in private
`anyrun-comment-requests` storage and a pending marker. No worker message is sent
until the child Logic App calls the dispatch Function with that saved job ID.
HTTP input cannot replace the saved evidence. The selected platform's profile
from the manual Logic App is frozen before publishing the queue message.

If discovery returns a response that is lost, the pending request is returned on
the next poll. Dispatch uses an expiring per-request lease. If the queue accepted
a message but its response/checkpoint was lost, a retry keeps the same payload
and job ID; the shared worker uses its original per-job lease/checkpoints. An
ambiguous paid Sandbox POST still requires recovery if its UUID was not saved.
Ambiguous queue redispatch stops after 24 hours so it cannot recreate a paid job
after the original status lifecycle might have removed its checkpoint. Inspect
saved status/task records before recovery. Terminal pre-dispatch evidence/status
rejections are also written to the Defender alert, with deduplicated notification.

Initial profiles in Function settings are for comment validation/preparation.
The **manual analysis Logic App** supplies final manual analysis options at first
dispatch. Its three analysis-options actions are cloned from the original defaults,
with user tags removed. Automatic and manual workflows have separate editable
analysis profiles; editing one workflow does not automatically edit the other.
Privacy selected at deployment initializes both. Valid frozen dispatch options
are not changed by a later retry/reconfiguration.

## Settings, resource usage and changing the mode

Comment discovery uses lastUpdateTime windows with 10-minute overlap, 500 alerts
per page, at most five list pages and 20 Microsoft HTTP attempts per invocation,
with a 45-second poller budget. A full active-alert reconciliation starts 30 minutes
after the previous full reconciliation completes. It progresses by pages across
minute invocations. Full Retry-After cooldowns are persisted. Microsoft's mutable
skip pagination is not a snapshot; overlapping scans and reconciliation reduce
miss risk but do not create a service guarantee. Processing delay depends on
alert volume, pagination and Microsoft API throttling.

Worker/other integrations are outside the poller request budget. OAuth, Azure
Storage and Logic App action counts are separate. The configured 2-GB Flex instance
size, Storage traffic, Logic App runs/actions, logs and analyses have costs even
when no analyst launches a file. Do not promise a free polling service.

The UI's selected mode sets Function `ANYRUN_LAUNCH_MODE`, comment-enabled settings
and all three Logic App states. Change through a coordinated ARM redeployment with
the same instance after active jobs finish; changing only the Function setting does
not enable a disabled Logic App. A fresh default `commentStartAt` ignores commands
before that redeployment. Preserve the previous explicit timestamp if intentional
continuity is required.

Original evidence/status lifecycle policies are unchanged: evidence one day, status
seven days when enabled. New command registries and request journals have no automatic
expiry; do not delete pending/ambiguous entries. Define journal retention for
the deployment and account for API usage across its workflows and workers.

## Repository files

```text
Function App/
  ANYRUN-Sandbox-MDE-FA.json
  ANYRUN-Sandbox-MDE-FA.zip
  createUiDefinition.json
Logic App/
  ANYRUN-Sandbox-MDE-LA.json
  ANYRUN-Sandbox-MDE-Comments-LA.json
  ANYRUN-Sandbox-MDE-Comment-Analysis-LA.json
scripts/
  build.py
  New-DeployLink.ps1
src/
README.md
```

`src/` contains the Function runtime. `Logic App/` contains the workflow resource
fragments included in the complete deployment template; these fragments are not
separate deployment entry points.

After editing runtime source or workflow fragments, rebuild from this folder:

```bash
python3 scripts/build.py
```

The script rebuilds the Function ZIP from src and synchronizes the three workflow
fragments into the deployment template. Commit the updated source, fragments,
Function ZIP and deployment template together.
