import networkx as nx
import random
import shutil
import os

# Original network GML
original_gml = "networkinfo_staging.gml"

# Churn percentages, including 0% baseline
percentages = [0, 5, 10, 20, 40, 60, 80]

# Load the original network graph
G = nx.read_gml(original_gml)

# Output folder for churned networks (optional)
output_folder = "."
if not os.path.exists(output_folder):
    os.makedirs(output_folder)

for p in percentages:
    if p == 0:
        # 0% churn = copy the original network
        out_gml = os.path.join(output_folder, f"networkinfo_0.gml")
        shutil.copyfile(original_gml, out_gml)
        print(f"Created {out_gml} (0% churn)")
        continue

    H = G.copy()
    # Select only relay nodes (Guard, Middle, Exit)
    relays = [n for n, d in H.nodes(data=True) if d.get('type') in ['Guard', 'Middle', 'Exit']]
    num_to_remove = min(len(relays), max(1, int(len(relays) * p / 100)))
    
    # Randomly pick relays to remove
    to_remove = random.sample(relays, num_to_remove)
    H.remove_nodes_from(to_remove)

    out_gml = os.path.join(output_folder, f"networkinfo_{p}.gml")
    nx.write_gml(H, out_gml)
    print(f"Created {out_gml} with {num_to_remove} relays removed ({p}% churn)")

