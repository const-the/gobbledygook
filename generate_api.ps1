$target = Join-Path $PSScriptRoot "api"
Remove-Item -Path $target -Recurse -Force
docker run --rm -v "${PSScriptRoot}/docs/api:/spec" redocly/cli bundle openAPI.yaml -o bundled.yaml
docker run --rm -v "${PSScriptRoot}:/local" openapitools/openapi-generator-cli generate -i /local/docs/api/bundled.yaml -g python-fastapi -o /local/api
Remove-Item "${PSScriptRoot}/docs/api/bundled.yaml"
