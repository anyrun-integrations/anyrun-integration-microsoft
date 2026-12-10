# Deploy ANY.RUN Sandbox for Microsoft Defender for Office 365

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fanyrun-integrations%2Fanyrun-integration-microsoft%2Fadd-mdo-connector%2FMicrosoft%2520Defender%2520for%2520Office%2Fazure-app%2Fazuredeploy.json/createUIDefinitionUri/https%3A%2F%2Fraw.githubusercontent.com%2Fanyrun-integrations%2Fanyrun-integration-microsoft%2Fadd-mdo-connector%2FMicrosoft%2520Defender%2520for%2520Office%2Fazure-app%2FcreateUiDefinition.json)

The button opens the same [deployment wizard](createUiDefinition.json) as the Marketplace package. Azure loads the form, ARM template, and Function ZIP from the `add-mdo-connector` branch. Use [Advanced ARM deployment](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fanyrun-integrations%2Fanyrun-integration-microsoft%2Fadd-mdo-connector%2FMicrosoft%2520Defender%2520for%2520Office%2Fazure-app%2Fazuredeploy.json) if you need to supply overrides such as the ANY.RUN service domain or Application Insights.

## Before deploying

- Choose a region that supports [Azure Functions Flex Consumption](https://learn.microsoft.com/en-us/azure/azure-functions/flex-consumption-how-to#view-currently-supported-regions).
- Use an Azure account that can deploy resources to the target resource group. [Azure deployment permissions](https://learn.microsoft.com/en-us/azure/azure-resource-manager/templates/deploy-to-azure-button#required-permissions)
- Use a Microsoft Entra app registration in the subscription's tenant. Have its application (client) ID, client secret **Value**, and your ANY.RUN Sandbox API key ready.

### Application permissions

In the Entra app registration, open **API permissions → Add a permission**, select the API in the table, and add the listed **Application permissions**. Then select **Grant admin consent**.

| API | Application permission | Used for | When needed |
| --- | --- | --- | --- |
| Microsoft Graph | `SecurityAlert.ReadWrite.All` | Read MDO alerts, evidence, and analyst comments. Post results to alerts and reopen resolved alerts based on the Sandbox verdict. [Create alert comment](https://learn.microsoft.com/en-us/graph/api/security-alert-post-comments?view=graph-rest-1.0) · [Update alert](https://learn.microsoft.com/en-us/graph/api/security-alert-update?view=graph-rest-1.0) | Both trigger modes. |
| Microsoft Graph | `Mail.Read` | Find the message in the recipient's Exchange Online mailbox and download its full `.eml` or individual file attachments. [Get message MIME](https://learn.microsoft.com/en-us/graph/api/message-get?view=graph-rest-1.0) · [Get attachment](https://learn.microsoft.com/en-us/graph/api/attachment-get?view=graph-rest-1.0) | Full email or attachment analysis, including `ANYRUN EMAIL` and `ANYRUN FILE`. |
| Microsoft Graph | `SecurityAnalyzedMessage.Read.All` | Find the Defender analyzed email record and retrieve its URLs. [List analyzed emails](https://learn.microsoft.com/en-us/graph/api/security-collaborationroot-list-analyzedemails?view=graph-rest-1.0) · [Get analyzed email URLs](https://learn.microsoft.com/en-us/graph/api/security-analyzedemail-get?view=graph-rest-1.0) | URL analysis when retrieving links from analyzed email records. URLs already present in alert evidence can be submitted with the alert permission. |
| Microsoft Graph | `SecurityIncident.ReadWrite.All` | Read the related incident, post an analysis comment, or update its verdict tag. [Create incident comment](https://learn.microsoft.com/en-us/graph/api/security-incident-post-comments?view=graph-rest-1.0) · [Update incident](https://learn.microsoft.com/en-us/graph/api/security-incident-update?view=graph-rest-1.0) | When either incident comments or incident tags are enabled. The wizard enables both by default. |
| WindowsDefenderATP | `Ti.ReadWrite.All` | Import IOCs into Defender for Endpoint. [Import indicators](https://learn.microsoft.com/en-us/defender-endpoint/api/import-ti-indicators) | When **Indicator action** is **Audit** (wizard default) or **Block**. Select **Do not import IOCs** for an MDO-only deployment. |

If mailbox access is scoped, include the recipient mailboxes whose emails and attachments the connector will analyze.

If you plan to omit incident enrichment at deployment, use **Advanced ARM deployment** and set both `incidentComments` and `incidentTags` to `disabled`. For an existing installation, set `incident_comments` and `incident_tags` to `false` in the Logic App Designer and run **Apply settings**.

## Deploy and verify

1. Select **Deploy to Azure** and choose a new or existing resource group on **Basics**. Use a distinct instance name to install a separate connector in the same group. On **Connections**, enter the Entra application client ID, the client secret value and the ANY.RUN Sandbox API key. Select **Indicator action**. **Audit** is the wizard default, **Block** creates blocking indicators, and **Do not import IOCs** disables Endpoint import.
2. On **MDO settings**, choose **Alerts (automatic)** or **Comment (manual)**. **Complete email (.eml)** is selected by default. Clear it to select **URLs**, **Attachments**, or both. The poll interval starts at 5 minutes for Alerts or 1 minute for Comment. You can set it to any whole number from 1 to 60 minutes.
3. Select **Review + create**. When deployment succeeds, confirm that Functions **discover**, **configuration** and **alert_status** are present. Open the Logic App Designer, change a setting, save the workflow and run **Apply settings** manually. Look for a successful **Save configuration** action in the Logic App run history.
4. Create a fresh alert for a test message that contains the selected analysis objects. In `comment` mode, post `ANYRUN ANALYZE` on that alert. In `alerts` mode, the connector picks up the alert automatically if it matches the filters. Verify that ANY.RUN received the expected object and that the result appears in Defender.
5. To verify alert reopening, resolve a test alert before ANY.RUN returns a **Malicious activity** or **Suspicious activity** verdict. The alert should move to **In progress** and show a verdict-based comment in **Comments & history**.

In **Alerts** mode, set `excluded_reporters` in the Logic App Designer's **MDO alert filters** to the email addresses to skip, then run **Apply settings**. The connector skips an alert when every reporter listed in its Microsoft Graph submission evidence is excluded. [Microsoft Graph submission evidence](https://learn.microsoft.com/en-us/graph/api/resources/security-submissionmailevidence?view=graph-rest-1.0)

If you're updating a Function App directly, set its `DefenderIndicatorAction` environment variable to `Audit`, `Block` or `Disabled`. Successful imports appear in **Settings → Endpoints → Indicators**. The MDO alert shows how many indicators Defender accepted and rejected.

The wizard uses the default ANY.RUN analysis profile. To preview it, paste the contents of [createUiDefinition.json](createUiDefinition.json) into the [Create UI Definition Sandbox](https://portal.azure.com/#blade/Microsoft_Azure_CreateUIDef/SandboxBlade) and select **Preview**.
