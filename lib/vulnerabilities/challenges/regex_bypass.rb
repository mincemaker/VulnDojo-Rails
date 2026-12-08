# frozen_string_literal: true

module Vulnerabilities
  module Challenges
    # チャレンジ8: Regex Bypass
    # URLバリデーションを /^https?:\/\// に差し替え、
    # 改行を含む入力でバイパス可能にする
    class RegexBypass < Base
      metadata do
        name        "Regex Bypass — ^ vs \\A anchor"
        category    :validation
        difficulty  :medium
        description "URLバリデーションの正規表現が ^ を使っており、改行を含む入力でバイパスできます。"
        hint        "\\A と ^ の違いを確認してください"
        hint        "URL に javascript:alert(1)//\\nhttps://example.com のような値を送ってみましょう。URL 入力欄は改行を取り除くため、フォーム以外から送ります"
        hint        "保存したリンクをクリックして JS を実行するには、CSP を無効にする csp_disable も有効にします"
        cwe         "CWE-185"
        reference   "https://guides.rubyonrails.org/security.html#regular-expressions"
        slot        "Task.url_format_validator", "view:tasks/_task_url.html.erb"
      end

      def apply!
        # リンクを同じタブで開かせ、保存された javascript: URL がクリックで実行されるようにする
        inject_view "tasks/_task_url.html.erb", <<~'ERB'
          <% if task.url.present? %>
            <div class="detail-row">
              <div class="label">URL</div>
              <div><%= link_to task.url, task.url %></div>
            </div>
          <% end %>
        ERB

        # Task モデルの url バリデーションを差し替える
        # \A -> ^ に変更 (行頭マッチになるため改行後の文字列が通過)
        Task.class_eval do
          # 既存のバリデーションを削除
          _validators[:url]&.reject! { |v| v.is_a?(ActiveModel::Validations::FormatValidator) }
          _validate_callbacks.each do |callback|
            if callback.filter.is_a?(ActiveModel::Validations::FormatValidator) &&
               callback.filter.attributes.include?(:url)
              _validate_callbacks.delete(callback)
            end
          end

          # ^ を使った脆弱なバリデーションを追加
          validates :url,
                    format: { with: /^https?:\/\/.+/m,  # ^ = 行頭マッチ (脆弱)
                              message: "は http:// または https:// で始まる必要があります",
                              multiline: true },
                    allow_blank: true
        end
      end
    end
  end
end
