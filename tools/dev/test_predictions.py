#!/usr/bin/env python
"""Test predictions after ML training."""

from agent.ml_model import MLModel

ml = MLModel(model_type="RandomForest")

print("=== Test de prédiction sur différents types d'attaques ===\n")

# Features normales
normal_features = [55, 5, 2, 1, 160, 2, 60, 2, 120, 1.0, 2]
pred_normal = ml.predict_attack(normal_features)
print(f"✅ Paquet normal     : {'Attaque' if pred_normal == 1 else 'Normal'}")

# Features syn_flood (élevées syn_count, udp_count)
syn_flood_features = [250, 3, 80, 5, 100, 1, 5, 1, 40, 0.1, 10]
pred_syn = ml.predict_attack(syn_flood_features)
print(f"🔶 syn_flood        : {'Attaque détectée' if pred_syn == 1 else 'Non détectée'}")

# Features port_scan (beaucoup de ports uniques)
port_scan_features = [150, 50, 10, 2, 80, 15, 30, 5, 60, 3.5, 30]
pred_port = ml.predict_attack(port_scan_features)
print(f"🔷 port_scan        : {'Attaque détectée' if pred_port == 1 else 'Non détectée'}")

# Features udp_flood
udp_flood_features = [200, 10, 5, 80, 90, 2, 10, 1, 50, 0.5, 5]
pred_udp = ml.predict_attack(udp_flood_features)
print(f"🔶 udp_flood        : {'Attaque détectée' if pred_udp == 1 else 'Non détectée'}")

# Features arp_spoofing (ratio anormal, many unique dst IPs)
arp_spoof_features = [80, 100, 5, 3, 70, 50, 45, 3, 35, 2.5, 80]
pred_arp = ml.predict_attack(arp_spoof_features)
print(f"🔸 arp_spoofing     : {'Attaque détectée' if pred_arp == 1 else 'Non détectée'}")

print("\n=== Résumé ===")
print(f"Modèle entraîné: {ml.is_trained}")
print(f"Accuracy : {ml.last_accuracy}")

# Vérifier quels types sont maintenant détectés
detected = []
if pred_syn == 1:
    detected.append("syn_flood")
if pred_port == 1:
    detected.append("port_scan")
if pred_udp == 1:
    detected.append("udp_flood")
if pred_arp == 1:
    detected.append("arp_spoofing")

print(
    f"Attaques détectées par le modèle entraîné: {detected if detected else 'Aucune des 4 types testées'}"
)
