# frozen_string_literal: true

require "test_helper"
require_relative "e2e_helper"

class RegexBypassTest < ActiveSupport::TestCase
  include E2EHelper

  # 1行目が普通の名前、2行目がタグ。^...$ は1行目だけで合格する
  PAYLOAD  = "alice\n<img src=x onerror=alert(1)>"
  INJECTED = "<img src=x onerror=alert(1)>"

  # 起動のたびに差し込まれたビューが消えるので、ヘッダーを読むサーバーを最後に起動する
  setup do
    @safe_server = ServerPool.acquire(vuln_challenges: "")
    @both_server = ServerPool.acquire(vuln_challenges: "ssrf,regex_bypass")
    @vuln_server = ServerPool.acquire(vuln_challenges: "regex_bypass")
  end

  # 名前の重複を避けるため、1行目の末尾に乱数を付ける
  def signup(server, name)
    unless name.empty?
      first, rest = name.split("\n", 2)
      name = [first + SecureRandom.hex(3), rest].compact.join("\n")
    end
    res = server.get("/signup")
    cookie = latest_cookie(res)
    body = URI.encode_www_form(
      "authenticity_token"          => extract_csrf_token(res.body),
      "user[name]"                  => name,
      "user[email]"                 => "regex_#{SecureRandom.hex(6)}@example.com",
      "user[password]"              => TEST_USER_PASSWORD,
      "user[password_confirmation]" => TEST_USER_PASSWORD
    )
    res = server.post("/signup", body: body, headers: { "Cookie" => cookie })
    [res, latest_cookie(res, cookie)]
  end

  def header(server, cookie)
    server.get("/tasks", headers: { "Cookie" => cookie }).body.force_encoding("UTF-8")
  end

  test "SAFE: a name with a newline is rejected by the \\A...\\z check" do
    res, = signup(@safe_server, PAYLOAD)
    assert_equal "422", res.code
  end

  test "SAFE: a Japanese name with a hyphen is accepted and escaped in the header" do
    res, cookie = signup(@safe_server, "デモユーザ-")
    assert_equal "302", res.code
    assert_match(/👤 デモユーザ-\h{6}</, header(@safe_server, cookie))
  end

  # 空の名前は presence のエラーだけを出し、形式のエラーを重ねない
  [:safe, :vuln].each do |mode|
    test "#{mode.upcase}: a blank name reports only the presence error" do
      res, = signup(instance_variable_get("@#{mode}_server"), "")
      assert_equal "422", res.code
      refute_includes res.body.force_encoding("UTF-8"), "のみ使えます"
    end
  end

  test "VULN: single-line markup is still rejected" do
    res, = signup(@vuln_server, "<b>x</b>")
    assert_equal "422", res.code
  end

  test "VULN: a name with a newline passes the ^...$ check and lands raw in the header" do
    res, cookie = signup(@vuln_server, PAYLOAD)
    assert_equal "302", res.code
    assert_includes header(@vuln_server, cookie), INJECTED
  end

  test "VULN with ssrf: both challenges work at the same time" do
    res, cookie = signup(@both_server, PAYLOAD)
    assert_equal "302", res.code
    assert_includes header(@both_server, cookie), INJECTED
    task = create_task_via_form(@both_server, title: "ssrf", url: "gopher://redis:6379/_PING", cookie: cookie)
    refute_nil task[:id], "ssrf must still let the task keep a gopher:// URL"
  end
end

# メタデータだけを読むのでサーバーを起動しない
class RegexBypassHintTest < ActiveSupport::TestCase
  test "hint suggests the payload the VULN test proves to pass validation" do
    hints = Vulnerabilities::Challenges::RegexBypass.meta[:hints]
    shown = RegexBypassTest::PAYLOAD.sub("\n", "\\n")
    assert hints.any? { |hint| hint.include?(shown) }, "A hint must name #{shown}"
    assert hints.any? { |hint| hint.include?("csp_disable") },
      "CSP blocks inline event handlers, so a hint must say csp_disable is needed to run the script"
  end
end
