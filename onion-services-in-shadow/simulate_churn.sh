#!/bin/bash
set -e

# Path to binaries
TOR_BIN=/usr/local/bin/tor
TGEN_BIN=/usr/local/bin/tgen
ONIONTRACE_BIN=/usr/local/bin/oniontrace

# Tornettools base folder
BASE_FOLDER=tornet1

# Churn percentages
PERCENTAGES=(0 5 10 20 40 60 80)

for p in "${PERCENTAGES[@]}"; do
    echo "=== Running scenario: $p% relay churn ==="

    # Create a fresh simulation folder
    SIM_FOLDER="${BASE_FOLDER}_${p}"
    if [ -d "$SIM_FOLDER" ]; then
        echo "Folder $SIM_FOLDER exists, removing..."
        rm -rf "$SIM_FOLDER"
    fi
    cp -r "$BASE_FOLDER" "$SIM_FOLDER"
    cd "$SIM_FOLDER"

    # Replace networkinfo with churned version
    cp "../networkinfo_${p}.gml" networkinfo.gml

    # Generate Tornettools simulation configs with extra parameters
    tornettools generate \
        relayinfo_staging_2023-04-01--2023-04-30.json \
        userinfo_staging_2023-04-01--2023-04-30.json \
        networkinfo.gml \
        ~/tornettools/tmodel-ccs2018.github.io \
        --network_scale 0.01 \
        --process_scale 0.01 \
        --tor-bin "$TOR_BIN" \
        --tgen-bin "$TGEN_BIN" \
        --oniontrace-bin "$ONIONTRACE_BIN" \
        --torperf_num_exit 0 \
        --torperf_num_onion_service 1 \
        --onion_service_user_scale 0.5 \
        --exit_user_scale 0.5 \
        --prefix tornet1

    # Run Shadow simulation
    shadow shadow.config.yaml

    # Parse logs with Tornettools
    tornettools parse .

    # Return to parent folder
    cd ..
done

echo "=== All scenarios completed ==="

