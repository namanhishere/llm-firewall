docker compose down
rm -rf data
mkdir -p data
chown 65534:65534 data
docker compose up -d --build
sleep 3
docker compose logs | grep "Admin"