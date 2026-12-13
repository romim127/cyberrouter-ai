$ErrorActionPreference = 'Stop'

# Ingresa tu clave de NVIDIA cuando aparezca este mensaje en PowerShell.
# Nunca pegues una clave real aquí: esta se lee de la variable de entorno NVIDIA_API_KEY
# o se te pedirá de forma segura al iniciar.
$clave = Read-Host 'Ingresa tu NVIDIA API Key (nvapi-...)' -AsSecureString
if ($clave.Length -eq 0) {
    throw 'Ingresa una clave de NVIDIA para iniciar el gateway.'
}

$claveAnterior = $env:NVIDIA_API_KEY
Push-Location -LiteralPath $PSScriptRoot
try {
    $env:NVIDIA_API_KEY = [System.Net.NetworkCredential]::new('', $clave).Password
    python -m uvicorn cyberrouter.gateway.main:app --port 8080
} finally {
    $env:NVIDIA_API_KEY = $claveAnterior
    $clave.Dispose()
    Pop-Location
}
