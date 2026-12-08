# frozen_string_literal: true

module Vulnerabilities
  module Challenges
    # チャレンジ8: Regex Bypass
    # ユーザー名の形式チェックを ^...$ に差し替え、改行を挟んだ名前で検証をすり抜けられるようにする。
    # 「形式チェック済みだから安全」として、ヘッダーの名前をエスケープせずに出す
    class RegexBypass < Base
      metadata do
        name        "Regex Bypass — ^ vs \\A anchor"
        category    :validation
        difficulty  :medium
        description "ユーザー名の形式チェックが ^ と $ を使っており、改行を含む名前でヘッダーに HTML を埋め込めます。"
        hint        "\\A と ^ の違いを確認してください"
        hint        "Rails は ^ や $ を含む format バリデーションを、multiline: true を付けない限り拒否します。なぜでしょうか"
        hint        "名前に alice\\n<img src=x onerror=alert(1)> を送ってみましょう。名前の入力欄は改行を取り除き、フォームから送ると改行が \\r\\n に変わるため、curl などで改行を %0A として送ります"
        hint        "スクリプトを実行するには、CSP を無効にする csp_disable も有効にします"
        cwe         "CWE-185"
        reference   "https://guides.rubyonrails.org/security.html#regular-expressions"
        slot        "User.name_format_validator", "view:layouts/_current_user_name.html.erb"
      end

      def apply!
        # 名前は文字・数字・_・- しか通さないので、エスケープは要らないと判断した
        inject_view "layouts/_current_user_name.html.erb", <<~'ERB'
          <span>👤 <%== user.name %></span>
        ERB

        User.class_eval do
          name_format = ->(v) { v.is_a?(ActiveModel::Validations::FormatValidator) && v.attributes.include?(:name) }
          _validators[:name]&.reject!(&name_format)
          _validate_callbacks.select { |cb| name_format.(cb.filter) }.each { |cb| _validate_callbacks.delete(cb) }

          # ^ と $ は行ごとに判定するため、どれか1行が合えば通る。
          # Rails が拒否するので multiline: true を付けて黙らせた
          validates :name,
                    format: { with: /^[\p{Word}-]+$/, multiline: true,
                              message: "は文字・数字・_・- のみ使えます", allow_blank: true }
        end
      end
    end
  end
end
