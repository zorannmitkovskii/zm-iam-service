package zm.iam.publicauth.mail;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The three mails in the three languages: same words as zm-notification-service sent. */
class AuthMailTemplatesTest {

    private static final String REALM = "event-app";
    private static final String CODE = "483920";

    @ParameterizedTest(name = "{0} in {1}")
    @CsvSource(delimiter = '|', value = {
            "EMAIL_VERIFICATION | mk | Вашиот код за потврда за Ivy Events    | Кодот важи 10 минути.",
            "EMAIL_VERIFICATION | sq | Kodi juaj i verifikimit për Ivy Events | Kodi skadon pas 10 minutash.",
            "EMAIL_VERIFICATION | en | Your Ivy Events verification code      | It expires in 10 minutes.",
            "PASSWORD_RESET     | mk | Нова лозинка за Ivy Events             | внесете го овој код",
            "PASSWORD_RESET     | sq | Rivendosni fjalëkalimin për Ivy Events | shkruani këtë kod",
            "PASSWORD_RESET     | en | Reset your Ivy Events password         | enter this code",
    })
    void codeMails(AuthMailTemplate template, String lang, String subject, String bodyPart) {
        RenderedMail mail = AuthMailTemplates.render(template, REALM, CODE, lang);

        assertThat(mail.subject()).isEqualTo(subject);
        assertThat(mail.htmlBody()).contains(bodyPart).contains(">" + CODE + "<");
    }

    @ParameterizedTest(name = "PASSWORD_CHANGED in {0}")
    @CsvSource(delimiter = '|', value = {
            "mk | Лозинката за Ivy Events е променета   | Заборавена лозинка",
            "sq | Fjalëkalimi për Ivy Events u ndryshua  | Keni harruar fjalëkalimin?",
            "en | Your Ivy Events password was changed   | Forgot password",
    })
    void passwordChanged(String lang, String subject, String bodyPart) {
        RenderedMail mail = AuthMailTemplates.render(AuthMailTemplate.PASSWORD_CHANGED, REALM, null, lang);

        assertThat(mail.subject()).isEqualTo(subject);
        assertThat(mail.htmlBody()).contains(bodyPart);
    }

    @ParameterizedTest(name = "ACCOUNT_EXISTS in {0}")
    @CsvSource(delimiter = '|', value = {
            "mk | Веќе имате сметка на Ivy Events          | Заборавена лозинка",
            "sq | Ju tashmë keni një llogari në Ivy Events | Keni harruar fjalëkalimin?",
            "en | You already have an account at Ivy Events | Forgot password",
    })
    void accountExists(String lang, String subject, String bodyPart) {
        RenderedMail mail = AuthMailTemplates.render(AuthMailTemplate.ACCOUNT_EXISTS, REALM, null, lang);

        assertThat(mail.subject()).isEqualTo(subject);
        assertThat(mail.htmlBody()).contains(bodyPart)
                .contains("href=\"https://ivyevents.mk/" + lang + "/auth/login\"");
        assertThat(AuthMailTemplates.render(AuthMailTemplate.ACCOUNT_EXISTS, "menu-app", null, lang).htmlBody())
                .doesNotContain("href");
    }

    @Test
    @DisplayName("No language, or one we do not have, is English")
    void unknownLanguageIsEnglish() {
        String english = AuthMailTemplates.render(AuthMailTemplate.EMAIL_VERIFICATION, REALM, CODE, "en").subject();

        assertThat(AuthMailTemplates.render(AuthMailTemplate.EMAIL_VERIFICATION, REALM, CODE, null).subject())
                .isEqualTo(english);
        assertThat(AuthMailTemplates.render(AuthMailTemplate.EMAIL_VERIFICATION, REALM, CODE, "de").subject())
                .isEqualTo(english);
        assertThat(AuthMailTemplates.render(AuthMailTemplate.EMAIL_VERIFICATION, REALM, CODE, " MK-mk ").subject())
                .startsWith("Вашиот");
    }

    @Test
    @DisplayName("Another realm is named by its realm; the code is HTML-escaped")
    void brandAndEscape() {
        RenderedMail mail = AuthMailTemplates.render(AuthMailTemplate.EMAIL_VERIFICATION, "menu-app", "<b>&", "en");

        assertThat(mail.subject()).isEqualTo("Your menu-app verification code");
        assertThat(mail.htmlBody()).contains("&lt;b&gt;&amp;").doesNotContain("<b>&");
    }

    @Test
    @DisplayName("A code mail without a code is refused")
    void codeIsRequired() {
        assertThatThrownBy(() -> AuthMailTemplates.render(AuthMailTemplate.PASSWORD_RESET, REALM, " ", "en"))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
