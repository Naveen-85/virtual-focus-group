@description('Focus Group Tool — Azure infrastructure')
param location string = resourceGroup().location
param appName string = 'focus-group-tool'
param tenantId string
param clientId string

@secure()
param groqApiKey string

// ── Key Vault ───────────────────────────────────────────────────────────────
resource kv 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: '${appName}-kv'
  location: location
  properties: {
    sku: { family: 'A', name: 'standard' }
    tenantId: subscription().tenantId
    enableRbacAuthorization: true
    softDeleteRetentionInDays: 7
  }
}

resource kvSecret 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: kv
  name: 'groq-api-key'
  properties: { value: groqApiKey }
}

// ── App Service Plan ────────────────────────────────────────────────────────
resource plan 'Microsoft.Web/serverfarms@2023-01-01' = {
  name: '${appName}-plan'
  location: location
  sku: { name: 'B1', tier: 'Basic' }
  properties: { reserved: true }
  kind: 'linux'
}

// ── App Service (Node backend) ──────────────────────────────────────────────
resource api 'Microsoft.Web/sites@2023-01-01' = {
  name: '${appName}-api'
  location: location
  identity: { type: 'SystemAssigned' }
  properties: {
    serverFarmId: plan.id
    siteConfig: {
      linuxFxVersion: 'PYTHON|3.12'
      appCommandLine: 'python -m uvicorn main:app --host 0.0.0.0 --port 8000'
      appSettings: [
        { name: 'ENVIRONMENT', value: 'production' }
        { name: 'AZURE_TENANT_ID', value: tenantId }
        { name: 'AZURE_CLIENT_ID', value: clientId }
        { name: 'GROQ_API_KEY', value: '@Microsoft.KeyVault(VaultName=${kv.name};SecretName=groq-api-key)' }
        { name: 'GROQ_MODEL', value: 'llama-3.3-70b-versatile' }
        { name: 'ALLOWED_ORIGINS', value: 'https://${appName}-static.azurestaticapps.net' }
        { name: 'SESSIONS_DIR', value: '/home/sessions' }
        { name: 'SCM_DO_BUILD_DURING_DEPLOYMENT', value: 'true' }
      ]
    }
    httpsOnly: true
  }
}

// ── Key Vault RBAC: grant API managed identity Secret User role ─────────────
resource kvRoleAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(kv.id, api.id, '4633458b-17de-408a-b874-0445c86b69e6')
  scope: kv
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4633458b-17de-408a-b874-0445c86b69e6') // Key Vault Secrets User
    principalId: api.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

// ── Static Web App (React + HTML frontends) ─────────────────────────────────
resource swa 'Microsoft.Web/staticSites@2023-01-01' = {
  name: '${appName}-static'
  location: location
  sku: { name: 'Standard', tier: 'Standard' }
  properties: {
    buildProperties: {
      appLocation: '/frontend-react'
      outputLocation: 'dist'
      appBuildCommand: 'npm run build'
    }
  }
}

// ── Outputs ─────────────────────────────────────────────────────────────────
output apiUrl string = 'https://${api.properties.defaultHostName}'
output staticUrl string = 'https://${swa.properties.defaultHostname}'
output keyVaultName string = kv.name
