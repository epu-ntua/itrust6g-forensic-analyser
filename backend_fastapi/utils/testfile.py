import requests

url = "https://demo.frigate.video/api/logs/nginx"

payload = {}
headers = {
  'Accept': 'application/json'
}

response = requests.request("GET", url, headers=headers, data=payload)

with open("nginx_logs.txt", "w", encoding="utf-8") as f:
    f.write(response.text)
    print("Response saved to nginx_logs.txt")
