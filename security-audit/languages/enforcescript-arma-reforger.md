# EnforceScript / Enfusion (Arma Reforger mods, server tooling, game-server REST/RCON glue)

Scope: mods run **inside the game server/client** — trust model = server authoritative, clients hostile.
## Checklist
- **Server authority**: every state-changing action initiated by a client RPC (`Rpc(RpcAsk_…)`, `[RplRpc(RplChannel.Reliable, RplRcver.Server)]`) must be **re-validated on the server**: caller identity/permissions, range/cooldown/inventory/cost, entity ownership, parameter bounds (NaN/∞/negative/huge), existence of referenced entities, rate-limit per player.
- **Replication (`[RplProp]`)**: no secrets/admin state replicated to clients; clients can't write replicated props; `RplRcver.Owner/Broadcast` correctness; no trust in client-supplied `RplId`/entity ids; join-in-progress state sync consistency.
- **Admin/privilege systems**: admin lists/roles from server config only; no client-side checks; command handlers (chat commands, console) verify privilege on the server; GUID/identity spoof resistance (use backend identity, not display name).
- **Input from outside**: RestApi/`RestContext` callbacks, JSON/config files, workshop-supplied data, player names/chat text (injection into logs/UI/RCON/Discord relay: strip control chars, escape markdown/mentions), URLs fetched by server (SSRF via mod config).
- **Secrets**: API tokens/webhook URLs/RCON passwords never in mod source, server `config.json` committed to repos, or replicated; stored in server-side secret files with restricted perms; rotate if a mod was distributed with them (published `.pbo/.gproj` are readable!).
- **Persistence & backend glue (DB/HTTP/Discord)**: parameterised queries/HTTPS with cert verify; auth on backend endpoints used by the game server (shared secret/HMAC, replay-protected); backend must NOT trust game-server-reported player ids blindly if clients can influence them; rate limit and size-cap payloads.
- **DoS/perf**: unbounded loops in `EOnFrame/EOnPostFrame`, per-frame allocations, spawn spam (entity/vehicle/projectile limits), RPC flooding, huge string/array growth from client input, recursion; `ScriptInvoker` leaks; server tick-budget guard.
- **Exploits typical for MilSim mods**: duplicate-item/inventory race on disconnect, teleport via client-authoritative transform, ammo/health set via RPC, vehicle ownership hijack, spectator/camera info leaks (wallhack data), loadout/arsenal bypass, faction/slot hijacking, admin-menu RPC exposed, ban-evasion via identity reset.
- **Supply chain**: workshop dependencies pinned (version GUIDs), review third-party mods before enabling on server; mod load order conflicts overriding authz classes (`modded class`).
## Tools
Workbench script editor warnings, server logs at verbose during tests, manual RPC fuzz scripts (bounds/NaN/negative), review `modded class` overrides, grep: `Rpc(|RplRpc|RplProp|RestContext|GetGame().GetRestApi|FileIO|JsonApiStruct|GetPlayerManager|IsAdmin|HasPermission|SCR_.*Manager.*Set`.
