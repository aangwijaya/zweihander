from openai import OpenAI

client = OpenAI()
response = client.responses.create(model="m", input="x")
eval(response.output_text)
