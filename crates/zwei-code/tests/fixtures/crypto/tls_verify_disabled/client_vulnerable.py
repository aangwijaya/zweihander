import httpx

client = httpx.Client()
client.post("https://example.com", verify=False)
