<p align="center">
    <a href="#readme">
        <img alt="ANY.RUN logo" src="https://raw.githubusercontent.com/anyrun/anyrun-sdk/b3dfde1d3aa018d0a1c3b5d0fa8aaa652e80d883/static/logo.svg">
    </a>
</p>

# ANY.RUN Malware Sandbox Integration with Microsoft Defender for Endpoint

## Overview

This connector submits files and URLs from Microsoft Defender for Endpoint (MDE)
alerts to [ANY.RUN Sandbox](https://any.run/features/). The verdict, threat score,
report link and detected IOCs are added to the same alert. Importing IOCs into
Defender is optional.

## How it works

Choose the launch mode during deployment:

| Mode | How analysis starts |
|---|---|
| **Automatic** | A new MDE alert triggers analysis of its supported evidence. |
| **Comment** | An analyst selects a file or URL by adding a command to an alert. |
| **Both** | Automatic processing and comment commands work together. |


### Analyze from an alert comment

Open an MDE Antivirus/EDR alert in **New** or **InProgress** status and add one
of these commands as a new comment:

```text
ANYRUN invoice.exe
ANYRUN "C:\Users\user\Downloads\invoice.exe"
ANYRUN <SHA-256>
ANYRUN https://example.com/file
```

The target must be present in that alert's file or URL evidence. Commands from
all comment authors are accepted automatically. Comments are checked every minute
by default. In **Comment** or **Both** mode, set **Comment polling interval
(minutes)** during deployment to change this interval.

Use `ANYRUN LIST` to see the available objects. You can then select listed items
with a command such as `ANYRUN F1 U1`. Results appear in the alert comments.

## Requirements

- Microsoft Defender for Endpoint.
- An ANY.RUN Sandbox API key. Contact your [ANY.RUN account manager](https://app.any.run/contact-us/)
  or [request access](https://any.run/demo/).
- An Azure subscription and permission to deploy resources and assign roles.

## Installation

### App Registration

1. In **Microsoft Entra ID → App registrations**, register an application for the
   connector. Save its **Application (client) ID** and **Directory (tenant) ID**.
2. Open **Certificates & secrets → New client secret**. Save the secret **Value**
   for the deployment form.

![App registration](images/005.png)

### API permissions

Under **API permissions → Add a permission → APIs my organization uses**, select
**WindowsDefenderATP → Application permissions**. Add the permissions below and
grant administrator consent.

| Permission | Purpose |
|---|---|
| `Alert.ReadWrite.All` | Read alerts and add analysis results. |
| `Machine.LiveResponse` | Collect files through Live Response. |
| `Machine.ReadWrite.All` | Read machine and Live Response action information. |
| `Ti.Read.All` | Read Defender indicators. |
| `Ti.ReadWrite` | Import detected indicators. |
| `Library.Manage` | Upload file-collection scripts. |

![Application permissions](images/032.png)

### Enable Live Response Sessions

In the [Defender portal](https://security.microsoft.com), open
**Settings → Endpoints → Advanced features** and enable **Live Response**,
**Live Response for Servers** and **Live Response unsigned script execution**.
These settings are required for file collection.

![Live Response settings](images/002.png)

### Deploy the connector

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fanyrun-integrations%2Fanyrun-integration-microsoft%2Fmde-comment-trigger%2FMicrosoft%2520Defender%2520for%2520Endpoint%2FANYRUN-Sandbox-MDE%2FFunction%2520App%2FANYRUN-Sandbox-MDE-FA.json/createUIDefinitionUri/https%3A%2F%2Fraw.githubusercontent.com%2Fanyrun-integrations%2Fanyrun-integration-microsoft%2Fmde-comment-trigger%2FMicrosoft%2520Defender%2520for%2520Endpoint%2FANYRUN-Sandbox-MDE%2FFunction%2520App%2FcreateUiDefinition.json)

1. Choose the Azure subscription, resource group, region and launch mode. For
   **Comment** or **Both**, set the comment polling interval in minutes (default: **1**).
2. Enter the MDE application credentials and ANY.RUN API key. Select analysis
   privacy and the IOC action: **Audit**, **Block** or **Disabled**.
3. Select **Review + create**, then **Create**.

The wizard deploys the Function App, Logic Apps and storage together.

## Configuration

### Analysis parameters

Open the automatic or comment-analysis Logic App in Azure and select
**Logic app designer**. Analysis settings are grouped into three actions:

- **ANY.RUN general analysis options**
- **ANY.RUN Windows analysis options**
- **ANY.RUN Linux analysis options**

Use these actions to change analysis duration, operating system and other sandbox
options. Automatic and comment analysis have separate settings.
See the [ANY.RUN API documentation](https://any.run/api-documentation/) for
available options.

![Analysis settings](images/020.png)

### Alert filters

Automatic processing accepts alerts with file or URL evidence from
**WindowsDefenderAtp** (EDR) or **WindowsDefenderAv** (Antivirus). You can add
conditions to limit which alerts are sent for analysis.

1. Open the **automatic Logic App** in Azure and select
   **Development Tools → Logic app designer**.
2. Expand **Check if the alert has File or URL entities**, then
   **Check if the alert is from EDR or Antivirus**.
3. In its **True** branch, select **+ → Add an action → Condition**, before
   **Is machine has Windows OS**.

![Add an alert filter](images/045.png)

4. Configure the condition using **Insert dynamic content**. Select alert fields
   from **Alerts - Get single alert**, or device fields from
   **Machines - Get single machine**. Examples are listed below.
5. Move the entire **Is machine has Windows OS** action, including its Windows
   and Linux branches, into the new condition's **True** branch. In **False**,
   add **Terminate** with status **Succeeded** to skip alerts that do not match.
6. **Save** the Logic App.

#### Filter examples

| Analyze only | Dynamic content | Condition |
|---|---|---|
| High or medium severity alerts | **Alert Alert Severity** from **Alerts - Get single alert** | Two rows: equals `High` or equals `Medium`, joined with **OR**. |
| Malware alerts | **Alert Category** from **Alerts - Get single alert** | Equals `Malware`. |
| Devices with a specific tag | **Machine Machine tags** from **Machines - Get single machine** | Contains your device tag. |
| Devices in a specific RBAC group | **Machine RBAC group name** from **Machines - Get single machine** | Equals your group name. |

For example, this condition accepts either **High** or **Medium** severity:

![Filter by alert severity](images/055.png)

Device tags and RBAC groups are available under the machine action:

![Select device properties](images/060.png)

You can check device tags and group names in the Defender portal under
**Assets → Devices**.

These filters apply to **Automatic** processing. Comment commands use a separate
workflow and still accept supported evidence from **New** or **InProgress**
MDE Antivirus/EDR alerts, including in **Both** mode.
