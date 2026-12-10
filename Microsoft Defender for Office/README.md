# ANY.RUN Sandbox for Microsoft Defender for Office 365

The connector analyzes emails, attachments, and links from Microsoft Defender for Office 365 (MDO) alerts in ANY.RUN Sandbox.

## Installation

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fanyrun-integrations%2Fanyrun-integration-microsoft%2Fadd-mdo-connector%2FMicrosoft%2520Defender%2520for%2520Office%2Fazure-app%2Fazuredeploy.json/createUIDefinitionUri/https%3A%2F%2Fraw.githubusercontent.com%2Fanyrun-integrations%2Fanyrun-integration-microsoft%2Fadd-mdo-connector%2FMicrosoft%2520Defender%2520for%2520Office%2Fazure-app%2FcreateUiDefinition.json)

The button opens the same [deployment wizard](azure-app/createUiDefinition.json) as the Marketplace package. In the deployment wizard, choose a trigger mode and the objects to analyze. The default is **Alerts (automatic)** with full email analysis.

### Before deploying

- Choose a region that supports [Azure Functions Flex Consumption](https://learn.microsoft.com/en-us/azure/azure-functions/flex-consumption-how-to#view-currently-supported-regions).
- Use an Azure account that can deploy resources to the target resource group. [Azure deployment permissions](https://learn.microsoft.com/en-us/azure/azure-resource-manager/templates/deploy-to-azure-button#required-permissions)
- Use a Microsoft Entra app registration in the subscription's tenant. Have its application (client) ID, client secret **Value**, and your ANY.RUN Sandbox API key ready.

#### Application permissions

In the Entra app registration, open **API permissions → Add a permission**, select the API in the table, and add the listed **Application permissions**. Then select **Grant admin consent**.

| API | Application permission | Used for |
| --- | --- | --- |
| Microsoft Graph | `SecurityAlert.ReadWrite.All` | Read MDO alerts, evidence, and analyst comments. Post results to alerts and reopen resolved alerts based on the Sandbox verdict. [Create alert comment](https://learn.microsoft.com/en-us/graph/api/security-alert-post-comments?view=graph-rest-1.0) · [Update alert](https://learn.microsoft.com/en-us/graph/api/security-alert-update?view=graph-rest-1.0) |
| Microsoft Graph | `Mail.Read` | Find the message in the recipient's Exchange Online mailbox and download its full `.eml` or individual file attachments. [Get message MIME](https://learn.microsoft.com/en-us/graph/api/message-get?view=graph-rest-1.0) · [Get attachment](https://learn.microsoft.com/en-us/graph/api/attachment-get?view=graph-rest-1.0) |
| Microsoft Graph | `SecurityAnalyzedMessage.Read.All` | Find the Defender analyzed email record and retrieve its URLs. [List analyzed emails](https://learn.microsoft.com/en-us/graph/api/security-collaborationroot-list-analyzedemails?view=graph-rest-1.0) · [Get analyzed email URLs](https://learn.microsoft.com/en-us/graph/api/security-analyzedemail-get?view=graph-rest-1.0) |
| Microsoft Graph | `SecurityIncident.ReadWrite.All` | Read the related incident, post an analysis comment, or update its verdict tag. [Create incident comment](https://learn.microsoft.com/en-us/graph/api/security-incident-post-comments?view=graph-rest-1.0) · [Update incident](https://learn.microsoft.com/en-us/graph/api/security-incident-update?view=graph-rest-1.0) |
| WindowsDefenderATP | `Ti.ReadWrite.All` | Import IOCs into Defender for Endpoint. [Import indicators](https://learn.microsoft.com/en-us/defender-endpoint/api/import-ti-indicators) |

## How it works

- **Alerts (automatic)** checks for new MDO alerts and analyzes the selected objects when the alert matches your filters.
- **Comment (manual)** runs analysis when an analyst posts an `ANYRUN` command in an MDO alert comment. Use `ANYRUN EMAIL` for the full email, `ANYRUN FILE` for attachments, `ANYRUN URL` for links, or `ANYRUN ANALYZE` for the configured `analysis_targets`.

## Analysis results

- **MDO alert.** Comments include the ANY.RUN verdict, threat score when available, a link to the interactive report, and any suspicious or malicious indicators of compromise (IOCs). If a **Resolved** alert receives a **Malicious activity** or **Suspicious activity** verdict, the connector moves it to **In progress** and records the reason in a comment.
- **Defender incident.** The connector can post the analysis summary and add an ANY.RUN verdict tag to the linked incident.
- **Defender for Endpoint.** Select **Audit** or **Block** during setup to import suspicious and malicious SHA-256 hashes, IP addresses, domains, and URLs into **Settings → Endpoints → Indicators**.

![ANY.RUN verdict and report link in an MDO alert](images/defender-alert-results.png)

![ANY.RUN analysis summary and verdict tag in a Defender incident](images/defender-incident-results.png)

## Change your settings

Open the connector's Logic App in Azure Portal. In **Designer**, edit **MDO source and object settings** or **MDO alert filters**, select **Save**, then **Run**. In the latest run, check that **Save configuration** succeeded. The connector uses the updated settings on its next polling pass. If you switch trigger modes in Designer, set the polling interval separately.

![Trigger mode and analysis targets in the Logic App Designer](images/logic-app-settings.png)

## MDO settings

The four alert filters apply to automatic analysis. Leave a filter as `[]` to skip filtering on that field. Title, severity, direction, and reporter matching ignore case.

| Parameter | What it does | Values and examples | Default |
| --- | --- | --- | --- |
| `trigger_mode` | Selects how analysis starts. | `alerts` for automatic analysis or `comment` for manual commands. | `alerts` |
| `analysis_targets` | Selects what automatic analysis and `ANYRUN ANALYZE` submit. | `["email"]` for the full email (.eml), `["urls"]`, `["attachments"]`, or `["urls", "attachments"]` for separate analyses. | `["email"]` |
| `max_objects_per_alert` | Caps the total number of objects per analysis request. | Whole number from `1` to `100`. The limit is shared by URLs and attachments when both are selected. | `5` |
| `url_exclusion_regex` | Skips matching URL submissions in either mode. | JSON array of case-insensitive regular expressions. `["^https?://example\\.com/downloads/"]` skips links under that path. | `[]` |
| `poll_interval_minutes` | Sets how often to check for alerts or commands. | Whole number from `1` to `60`. | `5` in Alerts, `1` in Comment at setup. |
| `lookback_hours` | Sets how far back the additional Comment-mode scan looks for alerts with commands. | Whole number from `1` to `168` hours. | `24` |
| `incident_comments` | Posts an analysis summary to the related incident. | `true` or `false`. | `true` |
| `incident_tags` | Adds ANY.RUN verdict tags to the related incident. | `true` or `false`. | `true` |
| `alert_titles` | Allows alerts with matching full titles. | Array of exact titles, for example `["Email reported by user as malware or phish"]`. | `[]` |
| `alert_severities` | Allows alerts with selected severities. | `unknown`, `informational`, `low`, `medium`, `high`, `unknownfuturevalue`. Example `["medium", "high"]`. | `[]` |
| `mail_directions` | Limits analysis to emails traveling in the selected directions. | `inbound`, `outbound`, `intraorg` (internal). Example `["inbound", "intraorg"]`. | `[]` |
| `excluded_reporters` | Skips an alert when every linked report has a reporter on this list. | Reporter email addresses, for example `["employee@contoso.com", "soc@contoso.com"]`. | `[]` |
