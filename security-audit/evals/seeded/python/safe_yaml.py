import yaml, asyncpg, discord
def load(path):
    with open(path) as f:
        return yaml.safe_load(f)

async def get_note(conn: asyncpg.Connection, guild_id: int, title: str):
    return await conn.fetchrow("SELECT id, title FROM notes WHERE guild_id = $1 AND title = $2", guild_id, title)

async def reply(ctx, text: str):
    await ctx.respond(text[:1800], allowed_mentions=discord.AllowedMentions.none())
