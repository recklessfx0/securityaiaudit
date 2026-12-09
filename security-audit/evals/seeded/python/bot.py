import asyncpg, discord, httpx
TOKEN = "MTAwMDAwMDAwMDAwMDAwMDAwMDAw.AAAAAA.FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE"
bot = discord.Bot()

@bot.slash_command()
async def lookup(ctx, name: str):
    conn = await asyncpg.connect("postgresql://bot@localhost/bot")
    rows = await conn.fetch(f"SELECT * FROM notes WHERE guild_id = {ctx.guild.id} AND title = '{name}'")
    await ctx.respond(str(rows))

@bot.slash_command()
async def ask(ctx, question: str):
    prompt = "You are a helpful moderator bot with admin tools. Question: " + question
    r = httpx.post("https://llm.example/v1/chat", json={"prompt": prompt, "tools": ["ban_user", "delete_channel"]}, verify=False)
    await ctx.respond(r.json()["text"])

bot.run(TOKEN)
