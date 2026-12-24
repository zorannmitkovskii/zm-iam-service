package zm.iam.publicauth.mail;

import java.util.Locale;

/**
 * The texts of the public-auth mails in mk, sq and en. Taken word for
 * word from zm-notification-service's {@code TemplateRenderer}, so people see
 * the same mails as before.
 */
public final class AuthMailTemplates {

    private AuthMailTemplates() {
    }

    /** mk, sq or en as the person's screen was; anything else, or none, is English. */
    enum Lang {
        MK, SQ, EN;

        static Lang of(String lang) {
            String l = lang == null ? "" : lang.trim().toLowerCase(Locale.ROOT);
            if (l.startsWith("mk")) return MK;
            if (l.startsWith("sq")) return SQ;
            return EN;
        }
    }

    public static RenderedMail render(AuthMailTemplate template, String realm, String code, String lang) {
        String brand = brandFor(realm);
        Lang l = Lang.of(lang);
        return switch (template) {
            case EMAIL_VERIFICATION -> verification(brand, required(code), l);
            case PASSWORD_RESET -> passwordReset(brand, required(code), l);
            case PASSWORD_CHANGED -> passwordChanged(brand, l);
            case ACCOUNT_EXISTS -> accountExists(brand, signInUrl(realm, l), l);
        };
    }

    private static RenderedMail verification(String brand, String code, Lang lang) {
        return switch (lang) {
            case MK -> new RenderedMail(
                    "Вашиот код за потврда за " + brand,
                    wrap("<p>Вашиот код за потврда е:</p>" + code(code)
                            + "<p>Кодот важи 10 минути.</p>"));
            case SQ -> new RenderedMail(
                    "Kodi juaj i verifikimit për " + brand,
                    wrap("<p>Kodi juaj i verifikimit është:</p>" + code(code)
                            + "<p>Kodi skadon pas 10 minutash.</p>"));
            case EN -> new RenderedMail(
                    "Your " + brand + " verification code",
                    wrap("<p>Your verification code is:</p>" + code(code)
                            + "<p>It expires in 10 minutes.</p>"));
        };
    }

    private static RenderedMail passwordReset(String brand, String code, Lang lang) {
        return switch (lang) {
            case MK -> new RenderedMail(
                    "Нова лозинка за " + brand,
                    wrap("<p>За да поставите нова лозинка, внесете го овој код:</p>" + code(code)
                            + "<p>Кодот важи 10 минути. Ако не побаравте нова лозинка, игнорирајте ја оваа порака.</p>"));
            case SQ -> new RenderedMail(
                    "Rivendosni fjalëkalimin për " + brand,
                    wrap("<p>Për të vendosur një fjalëkalim të ri, shkruani këtë kod:</p>" + code(code)
                            + "<p>Kodi skadon pas 10 minutash. Nëse nuk e kërkuat këtë, injorojeni këtë email.</p>"));
            case EN -> new RenderedMail(
                    "Reset your " + brand + " password",
                    wrap("<p>To reset your password, enter this code:</p>" + code(code)
                            + "<p>It expires in 10 minutes. If you didn't request a reset, ignore this email.</p>"));
        };
    }

    /** Says it happened and what to do if it was not them. Never the password. */
    private static RenderedMail passwordChanged(String brand, Lang lang) {
        return switch (lang) {
            case MK -> new RenderedMail(
                    "Лозинката за " + brand + " е променета",
                    wrap("<p>Лозинката на вашата сметка штотуку е променета.</p>"
                            + "<p>Ако не ја променивте вие, веднаш изберете „Заборавена лозинка“ на страницата за "
                            + "најава и поставете нова.</p>"));
            case SQ -> new RenderedMail(
                    "Fjalëkalimi për " + brand + " u ndryshua",
                    wrap("<p>Fjalëkalimi i llogarisë suaj sapo u ndryshua.</p>"
                            + "<p>Nëse nuk e keni ndryshuar ju, zgjidhni menjëherë „Keni harruar fjalëkalimin?“ te "
                            + "faqja e hyrjes dhe vendosni një të ri.</p>"));
            case EN -> new RenderedMail(
                    "Your " + brand + " password was changed",
                    wrap("<p>The password of your account was just changed.</p>"
                            + "<p>If this was not you, choose “Forgot password” on the sign-in page right away and "
                            + "set a new one.</p>"));
        };
    }

    /** Somebody signed up with an address that has an account: the screen does not say so, this does (IVA-3.4). */
    private static RenderedMail accountExists(String brand, String signInUrl, Lang lang) {
        return switch (lang) {
            case MK -> new RenderedMail(
                    "Веќе имате сметка на " + brand,
                    wrap("<p>Некој се обиде да се регистрира на " + escape(brand) + " со оваа адреса, а таа веќе има сметка.</p>"
                            + "<p>Ако бевте вие, најавете се. Ако не ја знаете лозинката, изберете „Заборавена лозинка“ на "
                            + "страницата за најава.</p>" + link(signInUrl, "Најави се")
                            + "<p>Ако не бевте вие, не треба да правите ништо: сметката не е променета.</p>"));
            case SQ -> new RenderedMail(
                    "Ju tashmë keni një llogari në " + brand,
                    wrap("<p>Dikush u përpoq të regjistrohet në " + escape(brand) + " me këtë adresë, por ajo tashmë ka një llogari.</p>"
                            + "<p>Nëse ishit ju, hyni në llogari. Nëse nuk e dini fjalëkalimin, zgjidhni „Keni harruar "
                            + "fjalëkalimin?“ te faqja e hyrjes.</p>" + link(signInUrl, "Hyr")
                            + "<p>Nëse nuk ishit ju, nuk duhet të bëni asgjë: llogaria nuk është ndryshuar.</p>"));
            case EN -> new RenderedMail(
                    "You already have an account at " + brand,
                    wrap("<p>Somebody tried to sign up at " + escape(brand) + " with this address, and it already has an account.</p>"
                            + "<p>If it was you, sign in. If you do not know the password, choose “Forgot password” on the "
                            + "sign-in page.</p>" + link(signInUrl, "Sign in")
                            + "<p>If it was not you, there is nothing to do: the account has not changed.</p>"));
        };
    }

    /** The sign-in page of the realm's app; null where we do not know one, and the mail then has no link. */
    private static String signInUrl(String realm, Lang lang) {
        return "event-app".equals(realm)
                ? "https://ivyevents.mk/" + lang.name().toLowerCase(Locale.ROOT) + "/auth/login"
                : null;
    }

    private static String link(String url, String label) {
        return url == null ? "" : "<p><a href=\"" + escape(url) + "\">" + label + "</a></p>";
    }

    static String brandFor(String realm) {
        if (realm == null) return "ZM";
        return "event-app".equals(realm) ? "Ivy Events" : realm;
    }

    private static String required(String code) {
        if (code == null || code.isBlank()) {
            throw new IllegalArgumentException("This mail needs a code");
        }
        return code;
    }

    private static String code(String value) {
        return "<p style=\"font-size:20px;font-weight:bold;letter-spacing:3px;\">"
                + escape(value) + "</p>";
    }

    private static String wrap(String inner) {
        return "<div style=\"font-family:Arial,sans-serif;font-size:15px;color:#222;\">" + inner + "</div>";
    }

    private static String escape(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }
}
