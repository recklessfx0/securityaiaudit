# C# / .NET (ASP.NET Core, Blazor, Unity)

## Sink grep
`Process.Start|BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter|TypeNameHandling|JavaScriptSerializer|XmlSerializer|DataContractSerializer|XmlDocument|XmlReader|DtdProcessing|SqlCommand\(.*\+|FromSqlRaw|ExecuteSqlRaw|\$"SELECT|string\.Format\(.*SELECT|Html\.Raw|@Html\.Raw|MarkupString|\[AllowAnonymous\]|\[Authorize\]|ValidateAntiForgeryToken|IgnoreAntiforgeryToken|ServerCertificateCustomValidationCallback|DangerousAcceptAnyServerCertificateValidator|MD5\.Create|SHA1\.Create|new Random\(|Path\.Combine|File\.(Read|Write|Open)|Assembly\.Load|Activator\.CreateInstance|Request\.Query|Redirect\(`
## Patterns
- Authorization: controllers/endpoints lacking `[Authorize]` (add a **FallbackPolicy requiring auth**), policy/role string typos, `[AllowAnonymous]` on inherited controllers, minimal APIs without `.RequireAuthorization()`, IDOR on `{id}`, over-posting (bind to DTOs; `[Bind]`/`TryUpdateModelAsync` allowlists), missing antiforgery on cookie-auth POSTs.
- Injection: `FromSqlRaw` w/ interpolation (use `FromSqlInterpolated`), Dapper string concat, LINQ dynamic (`System.Linq.Dynamic`), Razor `Html.Raw`, Blazor `MarkupString`, open redirect (`LocalRedirect`/`Url.IsLocalUrl`).
- Deserialisation: `BinaryFormatter` (obsolete—remove), Json.NET `TypeNameHandling != None`, `XmlSerializer` with attacker types, ViewState/MachineKey (legacy WebForms) exposure.
- Config: `appsettings*.json` secrets (use User Secrets/Key Vault), `UseDeveloperExceptionPage` in prod, CORS `AllowAnyOrigin().AllowCredentials()`, Kestrel limits, HSTS/HTTPS redirection, data-protection keys persisted & protected, cookie policy.
- Crypto: `DES/3DES/MD5/SHA1`, `Rfc2898DeriveBytes` low iterations, `Random` for tokens (use `RandomNumberGenerator`), `ServerCertificateValidationCallback` returns true.
## Tools
`dotnet list package --vulnerable --include-transitive` · Roslyn security analyzers (`SecurityCodeScan`, `Microsoft.CodeAnalysis.NetAnalyzers` CA2xxx/CA3xxx/CA5xxx) · `semgrep --config p/csharp` · `CodeQL (csharp)` · `dotnet-retire` · `ILSpy` for binaries.
