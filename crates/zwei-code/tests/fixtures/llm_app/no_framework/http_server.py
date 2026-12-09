import uvicorn
from myserver import App

app = App("svc")
app.run(transport="streamable-http", host="0.0.0.0")
