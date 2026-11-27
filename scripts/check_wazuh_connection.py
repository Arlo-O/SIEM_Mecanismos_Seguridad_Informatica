import requests
from pathlib import Path

config = {}
for line in Path('.env').read_text().splitlines():
    line = line.strip()
    if line and not line.startswith('#') and '=' in line:
        key, value = line.split('=', 1)
        config[key] = value

print('=== WAZUH API ===')
try:
    response = requests.post(
        config['WAZUH_SERVER_URL'] + '/security/user/authenticate',
        auth=(
            config['WAZUH_SERVER_USER'],
            config['WAZUH_SERVER_PASSWORD'],
        ),
        verify=config['WAZUH_SERVER_CA_BUNDLE'],
        timeout=10,
    )
    print('HTTP:', response.status_code)
    token = response.json().get('data', {}).get('token') if response.ok else None
    print('JWT recibido:', bool(token))
except requests.RequestException as error:
    print('Error de conexion:', type(error).__name__)

print('=== WAZUH INDEXER ===')
try:
    response = requests.get(
        config['WAZUH_INDEXER_URL'],
        auth=(
            config['WAZUH_INDEXER_USER'],
            config['WAZUH_INDEXER_PASSWORD'],
        ),
        verify=config['WAZUH_INDEXER_CA_BUNDLE'],
        timeout=10,
    )
    print('HTTP:', response.status_code)
    print('Autenticacion correcta:', response.status_code == 200)
except requests.RequestException as error:
    print('Error de conexion:', type(error).__name__)
