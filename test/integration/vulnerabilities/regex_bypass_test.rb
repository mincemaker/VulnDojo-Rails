# frozen_string_literal: true

require "test_helper"
require_relative "e2e_helper"

class RegexBypassTest < ActiveSupport::TestCase
  include E2EHelper

  # 改行を含む悪意あるURL: 1行目が javascript: 、2行目が https://...
  # ブラウザは URL 中の改行を取り除くため、// で2行目をコメントにする
  BYPASS_URL = "javascript:alert(1)//\nhttps://example.com"
  LEGIT_URL  = "https://example.com"

  setup do
    @safe_server = ServerPool.acquire(vuln_challenges: "")
    @vuln_server = ServerPool.acquire(vuln_challenges: "regex_bypass")
  end

  def create_task_with_url(server, url:)
    cookie = setup_session(server)
    res = server.get("/tasks/new", headers: { "Cookie" => cookie })
    cookie = latest_cookie(res, cookie)
    token = extract_csrf_token(res.body)

    body = URI.encode_www_form(
      "authenticity_token" => token,
      "task[title]"        => "Regex test",
      "task[url]"          => url
    )
    res = server.post("/tasks", body: body, headers: { "Cookie" => cookie })
    cookie = latest_cookie(res, cookie)
    { response: res, cookie: cookie }
  end

  test "SAFE: multiline bypass URL is rejected by \\A anchor" do
    result = create_task_with_url(@safe_server, url: BYPASS_URL)
    # \A anchor rejects the javascript: scheme
    assert_equal "422", result[:response].code,
      "Multiline URL should be rejected by \\A anchor validation"
  end

  test "SAFE: legitimate URL is accepted" do
    result = create_task_with_url(@safe_server, url: LEGIT_URL)
    assert_equal "302", result[:response].code, "Legit URL should be accepted"
  end

  test "VULN: multiline bypass URL passes ^ anchor validation" do
    result = create_task_with_url(@vuln_server, url: BYPASS_URL)
    # ^ anchor matches the https:// on the second line
    assert_equal "302", result[:response].code,
      "Multiline URL should pass ^ anchor validation (regex bypass vulnerability)"
  end
end

# メタデータだけを読むのでサーバーを起動しない
class RegexBypassHintTest < ActiveSupport::TestCase
  test "hint suggests the payload the VULN test proves to pass validation" do
    hints = Vulnerabilities::Challenges::RegexBypass.meta[:hints]
    shown = RegexBypassTest::BYPASS_URL.sub("\n", "\\n")
    assert hints.any? { |hint| hint.include?(shown) }, "A hint must name #{shown}"
    assert hints.any? { |hint| hint.include?("csp_disable") },
      "CSP blocks javascript: URLs, so a hint must say csp_disable is needed to run the link"
  end
end
