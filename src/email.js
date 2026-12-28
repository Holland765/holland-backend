import nodemailer from "nodemailer";
import { Resend } from "resend";

const resend = process.env.RESEND_API_KEY
  ? new Resend(process.env.RESEND_API_KEY)
  : null;

export const sendEmail = async ({ to, subject, text, html }) => {
  const { RESEND_FROM, SMTP_HOST, SMTP_USER, SMTP_PASSWORD, SMTP_FROM } = process.env;
  const hasSmtpConfig = Boolean(SMTP_HOST && SMTP_USER && SMTP_PASSWORD && SMTP_FROM);
  let resendError;

  if (resend && RESEND_FROM) {
    try {
      const { data, error } = await resend.emails.send({
        from: RESEND_FROM,
        to,
        subject,
        text,
        html,
      });

      if (error) throw new Error(error.message);
      return data;
    } catch (error) {
      resendError = error;
      if (!hasSmtpConfig) throw error;
      console.error("Resend email delivery failed; trying SMTP:", error.message);
    }
  }

  if (hasSmtpConfig) {
    const port = Number(process.env.SMTP_PORT || 587);
    const transporter = nodemailer.createTransport({
      host: SMTP_HOST,
      port,
      secure: port === 465,
      auth: { user: SMTP_USER, pass: SMTP_PASSWORD },
    });

    return transporter.sendMail({
      from: SMTP_FROM,
      to,
      subject,
      text,
      html,
    });
  }

  if (resendError) throw resendError;
  throw new Error("Email delivery is not configured");
};
