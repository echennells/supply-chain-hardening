# Minimal compact gem index. This checks the lock result independently of sch.
require "digest"
require "open3"
require "json"
require "rubygems/package"
require "socket"
require "time"

raise unless Process.euid == 1001 && Dir.children("/sys/class/net") == ["lo"]
raise unless Dir.home == Dir.pwd && Dir.home == "/home/lab"
version = ARGV.fetch(0)
raise unless `bundle --version`.strip.delete_prefix("Bundler version ") == version
ages = {"1.0.0"=>120, "1.1.0"=>60, "2.0.0"=>24}
boundary = {"1.0.0"=>120, "1.0.5"=>80, "1.0.9"=>71.5, "1.1.0"=>60, "2.0.0"=>24}
repo = {}
boundary.each_key do |v|
  spec = Gem::Specification.new do |s|
    s.name = "sch-example"
    s.version = v
    s.authors = ["Offline"]
    s.summary = "Local fixture"
    s.files = []
  end
  file = Gem::Package.build(spec, true)
  repo["/gems/#{file}"] = File.binread(file)
end
requests = []
server = TCPServer.new("127.0.0.1", 0)
Thread.new do
  loop do
    socket = server.accept
    begin
      verb, path = socket.gets.split
      while (line = socket.gets) && line != "\r\n"; end
      requests << path if verb == "GET"
      data = repo[path]
      body = data || "not found"
      socket.write "HTTP/1.1 #{data ? '200 OK' : '404 Not Found'}\r\nConnection: close\r\n" \
                   "Content-Type: application/octet-stream\r\nContent-Length: #{body.bytesize}\r\n\r\n"
      socket.write body unless verb == "HEAD"
    rescue Errno::EPIPE, Errno::ECONNRESET
    ensure
      socket.close
    end
  end
end
results = {}
(%w[control update-control policy undated partial reuse update local] + [48, 71, 72, 73]).each do |label|
  if label.is_a?(Integer)
    hours = label
    system("/opt/sch", "apply", "--home-only", "--release-age-hours=#{hours}", out: File::NULL, exception: true)
    raise unless File.read(".bundle/config").include?("BUNDLE_COOLDOWN: \"#{(hours + 23) / 24}\"")
    ages = boundary
    label = hours.to_s
  end
  if label == "policy"
    system("/opt/sch", "apply", "--home-only", "--release-age-hours=71", out: File::NULL, exception: true)
    raise unless File.read(".bundle/config").include?('BUNDLE_COOLDOWN: "3"')
    raise unless File.read(".gemrc").end_with?("\n:cooldown: 3\n")
  end
  if label == "undated"
    out, status = Open3.capture2("/opt/sch", "verify", "--json")
    raise unless [0, 1].include?(status.exitstatus)
    rows = JSON.parse(out).fetch("rows").select { |row| row["protection"] == "bundler publish-age gate" }
    raise unless rows.size == 1
    results["grade"] = rows.first["status"]
  end
  info = "---\n"
  ages.each do |v, hours|
    time = (Time.now.utc - hours*3600).iso8601
    checksum = Digest::SHA256.hexdigest(repo["/gems/sch-example-#{v}.gem"])
    missing = label == "undated" || (label == "partial" && v == "2.0.0")
    info << "#{v} |checksum:#{checksum}" + (missing ? "" : ",created_at:#{time}") + "\n"
  end
  repo["/info/sch-example"] = info
  repo["/versions"] = "---\nsch-example #{ages.keys.join(',')} #{Digest::MD5.hexdigest(info)}\n"
  repo["/names"] = "---\nsch-example\n"
  Dir.mkdir label
  File.write("#{label}/Gemfile", "source 'http://127.0.0.1:#{server.addr[1]}'\ngem 'sch-example'\n")
  lock = "#{label}/Gemfile.lock"
  File.write(lock, File.read("control/Gemfile.lock")) if %w[reuse update-control update].include?(label)
  if label == "local"
    Dir.mkdir("#{label}/.bundle")
    File.write("#{label}/.bundle/config", "---\nBUNDLE_COOLDOWN: '0'\n")
  end
  env = {"BUNDLE_USER_CACHE"=>File.expand_path("#{label}/cache"), "BUNDLE_RETRY"=>"0"}
  command = ["bundle", "lock"]
  command << "--update" if label.start_with?("update")
  requests.clear
  out, err, rc = Open3.capture3(env, *command, chdir: label)
  if label.start_with?("update")
    raise "no index request during #{label}" unless requests.include?("/info/sch-example")
  end
  if version == "4.0.13" && label == "update"
    raise (out + err) unless !rc.success? && (out + err).include?("2 versions excluded by the cooldown setting")
    raise unless File.read(lock) == File.read("control/Gemfile.lock")
    results[label] = "refused"
    next
  end
  raise (out + err).chars.last(500).join unless rc.success?
  if label == "reuse"
    # Prove that a fresh install can consume the seeded lock.
    original = File.binread("control/Gemfile.lock")
    raise "lock changed before installation" unless File.binread(lock) == original
    env.merge!("BUNDLE_FROZEN"=>"true", "BUNDLE_PATH"=>File.expand_path("reuse/pkgs"))
    requests.clear
    out, err, rc = Open3.capture3(env, "bundle", "install", chdir: label)
    raise (out + err).chars.last(500).join unless rc.success?
    raise requests.inspect unless requests.include?("/gems/sch-example-2.0.0.gem")
    raise unless Dir.glob("reuse/pkgs/**/specifications/sch-example-2.0.0.gemspec").size == 1
    raise unless File.binread(lock) == original
  end
  results[label] = File.read(lock)[/sch-example \(([\d.]+)\)/, 1]
end
# Bundler 4.1 takes the longer of its own wait and the one in ~/.gemrc, so a
# project's BUNDLE_COOLDOWN of 0 changes nothing there.
raise results.inspect unless results["control"] == "2.0.0" && results["local"] == (version == "4.1.2" ? "1.0.0" : "2.0.0")
raise results.inspect unless results["update-control"] == "2.0.0"
raise results.inspect unless results["update"] == (version == "4.0.13" ? "refused" : "2.0.0")
puts "UPDATE bundler #{version} #{results['update']}"
wait = results.values_at("48", "71", "72", "73")
expected_wait = results["policy"] == "1.0.0" ? %w[1.1.0 1.0.5 1.0.5 1.0.0] : ["2.0.0"] * 4
raise results.inspect unless wait == expected_wait
puts "WAIT bundler #{version} #{wait.join(' ')}"
observed = ["bundler", version, results["policy"], results["undated"], results["reuse"], "-",
            results["grade"], results["partial"], "-"]
expected = File.readlines("/suite/outcomes.txt").map(&:split).select { |row| row.first(2) == observed.first(2) }
raise observed.inspect unless expected == [observed]
puts "PASS #{observed.join(' ')}"
