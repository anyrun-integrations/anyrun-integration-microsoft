param(
    [Parameter(Mandatory=$true)]
    [ValidatePattern('^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$')]
    [string]$Repository,
    [ValidateNotNullOrEmpty()]
    [string]$Ref = 'main',
    [string]$RepositoryPath = ''
)
$ErrorActionPreference = 'Stop'

$segments = @($Repository -split '/') + @($Ref -split '/')
if ($RepositoryPath) {
    $segments += @($RepositoryPath.Trim('/') -split '/')
}
if (@($segments | Where-Object { $_ -in @('', '.', '..') }).Count) {
    throw 'Repository, ref and folder paths must use nonempty path segments without dot traversal.'
}
$encodedPath = ($segments | ForEach-Object { [Uri]::EscapeDataString($_) }) -join '/'
$packageBase = "https://raw.githubusercontent.com/$encodedPath/Function%20App/"
$templateUri = $packageBase + 'ANYRUN-Sandbox-MDE-FA.json'
$uiUri = $packageBase + 'createUiDefinition.json'
$deployUri = 'https://portal.azure.com/#create/Microsoft.Template/uri/' +
    [Uri]::EscapeDataString($templateUri) + '/createUIDefinitionUri/' +
    [Uri]::EscapeDataString($uiUri)

[pscustomobject]@{
    TemplateUrl = $templateUri
    UiDefinitionUrl = $uiUri
    FunctionPackageUrl = $packageBase + 'ANYRUN-Sandbox-MDE-FA.zip'
    DeployUrl = $deployUri
    Markdown = '[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](' + $deployUri + ')'
}
