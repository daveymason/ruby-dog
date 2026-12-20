# Strict Content Security Policy — all stylesheets and scripts are self-hosted
# (FatheadUI is vendored locally; zero external CDN requests).
Rails.application.configure do
  config.content_security_policy do |policy|
    policy.default_src :self
    policy.font_src    :self, :data
    policy.img_src     :self, :data
    policy.object_src  :none
    policy.base_uri    :self
    policy.form_action :self
    policy.frame_ancestors :none
    policy.script_src  :self
    policy.style_src   :self
  end
end
