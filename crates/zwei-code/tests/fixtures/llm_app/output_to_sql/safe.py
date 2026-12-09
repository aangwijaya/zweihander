from langchain_openai import ChatOpenAI

cursor.execute("select 1 where id = %s", (user_id,))
cursor.execute(query_text)
