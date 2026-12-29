#!/bin/sh
# Signs the Azure CLI in with the app registration from the env file, then starts the API, which starts the engine.
# The API does not wait for Azure: the sign-in runs beside it and is tried again when it fails.
azure_sign_in() {
  if [ -z "$AZURE_CLIENT_ID" ] || [ -z "$AZURE_CLIENT_SECRET" ] || [ -z "$AZURE_TENANT_ID" ]; then
    echo "azure cli: AZURE_CLIENT_ID, AZURE_CLIENT_SECRET or AZURE_TENANT_ID is not set, so az steps will not work"
    return
  fi
  for wait in 5 15 60 300 0; do
    if az login --service-principal --username "$AZURE_CLIENT_ID" --password="$AZURE_CLIENT_SECRET" --tenant "$AZURE_TENANT_ID" --output none 2>/dev/null; then
      [ -n "$AZURE_SUBSCRIPTION_ID" ] && az account set --subscription "$AZURE_SUBSCRIPTION_ID" 2>/dev/null
      echo "azure cli: signed in"
      return
    fi
    echo "azure cli: sign-in failed"
    [ "$wait" -gt 0 ] && sleep "$wait"
  done
}
azure_sign_in &
exec "$@"
