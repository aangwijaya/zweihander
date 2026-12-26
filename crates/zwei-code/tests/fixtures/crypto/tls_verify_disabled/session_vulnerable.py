import requests

session = requests.Session()
session.get("https://example.com", verify=False)
