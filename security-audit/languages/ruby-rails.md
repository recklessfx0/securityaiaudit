# Ruby / Rails

## Sink grep
`eval|instance_eval|class_eval|send\(|public_send|constantize|safe_constantize|Marshal\.load|YAML\.load|system\(|exec\(|\`|%x|Open3|open\(|IO\.popen|find_by_sql|where\(".*#\{|order\(params|pluck\(params|\.sanitize_sql|html_safe|raw\(|render inline|render file|render params|redirect_to params|params\.permit!|permit\(|skip_before_action|protect_from_forgery|verify_authenticity_token|config\.force_ssl|secret_key_base|Digest::MD5|rand\(|send_file|File\.(read|open)|ERB\.new|Net::HTTP|open-uri`
## Patterns
Mass assignment (`permit!`, over-broad `permit`), strong-params gaps on nested attrs; SQLi in `where("... #{}")`, `order(params[:sort])`, `pluck/ group / joins` with strings; unsafe reflection (`constantize/send` with params); `html_safe/raw` XSS; `render inline:`/ERB from input (SSTI); `skip_before_action :authenticate` / `verify_authenticity_token` exceptions; IDOR via `Model.find(params[:id])` (scope via `current_user.records.find`); deserialisation (`YAML.load`→`safe_load`, `Marshal`); open-uri/`open(user)` command execution; `secret_key_base` in repo; cookies serialiser; Active Storage direct uploads & content-type; Rack::Attack for throttling; `config.hosts`; ActionCable per-channel authz.
## Tools
`brakeman -A` (best Rails SAST) · `bundler-audit check --update` · `semgrep --config p/ruby --config p/rails` · `rubocop-rails + rubocop-security`.
