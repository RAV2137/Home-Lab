#!/bin/bash
cd IT-Tools
read -p "Naciśnij [Enter], aby włączyć IT-Tools..."
docker compose up -d

cd ../CyberChef
read -p "Naciśnij [Enter], aby włączyć CyberChef..."
docker compose up -d

read -p "Naciśnij [Enter], aby włączyć NetworkMonitor..."
cd ../network-monitor
docker compose up -d

read -p "Naciśnij [Enter], aby włączyć nginx..."
cd ../nginx
docker compose up -d
