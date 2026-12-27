import {
  SALT_ROUND,
  USER_ACCESS_TOKEN_SECRET_KEY,
  USER_REFRESH_TOKEN_SECRET_KEY,
} from "../../../config/config.service.js";
import {
  BadRequestException,
  compareHash,
  ConflictException,
  createLoginCredentials,
  createNumberOtp,
  emailEvent,
  emailTemplate,
  generateDecryption,
  generateEncryption,
  generateHash,
  NotFoundException,
  sendEmail,
} from "../../common/utils/index.js";
import jwt from "jsonwebtoken";
import {
  createOne,
  findOne,
  findOneAndUpdate,
  UserModel,
} from "../../DB/index.js";
import { OAuth2Client } from "google-auth-library";
import { model, plugin } from "mongoose";
import { ProviderEnum } from "../../common/enums/user.enum.js";
import {
  baseRevokeTokenKey,
  blockOtpKey,
  deleteKey,
  get,
  incr,
  keys,
  maxAttemptOtpKey,
  otpKey,
  set,
  ttl,
} from "../../common/services/index.js";
import { EmailEnum } from "../../common/enums/email.enum.js";

const sendEmailOtp = async ({ email, subject, title } = {}) => {
  const isBlockedTTL = await ttl(blockOtpKey({ email, subject }));
  if (isBlockedTTL > 0) {
    throw BadRequestException({
      message: ` Sorry we can't request a new OTP while you're blocked ,please try again after ${isBlockedTTL}`,
    });
  }

  const remainingOtpTTL = await ttl(otpKey({ email, subject }));
  if (remainingOtpTTL > 0) {
    throw BadRequestException({
      message: ` Sorry we can't request a new OTP untill the current one get expired ,please try again after ${remainingOtpTTL}`,
    });
  }

  const maxTrial = await get(maxAttemptOtpKey({ email, subject }));
  if (maxTrial >= 3) {
    await set({
      key: blockOtpKey({ email, subject }),
      value: 1,
      ttl: 7 * 60,
    });
    throw BadRequestException({ message: `you have reached the max trial ` });
  }
  const code = await createNumberOtp();
  await set({
    key: otpKey({ email, subject }),
    value: await generateHash({ plaintext: `${code}` }),
    ttl: 120,
  });

  //delegate task to run in emailEvent
  emailEvent.emit("sendEmail", async () => {
    await sendEmail({
      to: email,
      subject,
      html: emailTemplate({ code, title }),
    });

    await incr(maxAttemptOtpKey({ email, subject }));
  });
};

export const signup = async (inputs) => {
  const { fullName, email, password, phone } = inputs;
  const checkUserExist = await findOne({ model: UserModel, filter: { email } });
  if (checkUserExist) {
    return ConflictException({ message: "User already Exist" });
  }
  const user = await createOne({
    model: UserModel,
    data: {
      fullName,
      email,
      password: await generateHash({ plaintext: password }),
      phone: await generateEncryption(phone),
    },
  });
  await sendEmailOtp({
    email,
    subject: EmailEnum.ConfirmEmail,
    title: "Verify Email",
  });
  return user;
};

export const confirmEmail = async (inputs) => {
  const { email, otp } = inputs;
  const account = await findOne({
    model: UserModel,
    filter: {
      email,
      confirmEmail: { $exists: false },
      provider: ProviderEnum.System,
    },
  });
  if (!account) {
    return NotFoundException({ message: "fail to find matching account" });
  }

  //this is email has otp or not compare
  const hashOtp = await get(otpKey({ email, subject: EmailEnum.ConfirmEmail }));

  if (!hashOtp) {
    throw NotFoundException({ message: "Expired OTP" });
  }
  if (!(await compareHash({ plaintext: otp, cipherText: hashOtp }))) {
    throw ConflictException({ message: "Invalid otp" });
  }
  account.confirmEmail = new Date();
  await account.save();
  await deleteKey(await keys(otpKey({ email })));
  return;
};

export const resendConfirmEmail = async (inputs) => {
  const { email } = inputs;
  const account = await findOne({
    model: UserModel,
    filter: {
      email,
      confirmEmail: { $exists: false },
      provider: ProviderEnum.System,
    },
  });
  if (!account) {
    return NotFoundException({ message: "fail to find matching account" });
  }
  await sendEmailOtp({
    email,
    subject: EmailEnum.ConfirmEmail,
    title: "Verify Email",
  });
  return;
};

export const requestForgotPasswordOtp = async (inputs) => {
  const { email } = inputs;
  const account = await findOne({
    model: UserModel,
    filter: {
      email,
      confirmEmail: { $exists: true },
      provider: ProviderEnum.System,
    },
  });
  if (!account) {
    return NotFoundException({ message: "fail to find matching account" });
  }
  await sendEmailOtp({
    email,
    subject: EmailEnum.ForgotPassword,
    title: "reset code",
  });
  return;
};

export const verifyForgotPasswordOtp = async (inputs) => {
  const { email, otp } = inputs;
  const hashOtp = await get(
    otpKey({ email, subject: EmailEnum.ForgotPassword }),
  );

  if (!hashOtp) {
    throw NotFoundException({ message: "Expired OTP" });
  }
  if (!(await compareHash({ plaintext: otp, cipherText: hashOtp }))) {
    throw ConflictException({ message: "Invalid otp" });
  }
  return;
};

export const resetForgotPasswordOtp = async (inputs) => {
  const { email, otp, password } = inputs;
  await verifyForgotPasswordOtp({ email, otp });
  const user = await findOneAndUpdate({
    model: UserModel,
    filter: {
      email,
      confirmEmail: { $exists: true },
      provider: ProviderEnum.System,
    },
    update: {
      password: await generateHash({ plaintext: password }),
      changeCredentialTime: new Date(),
    },
  });
  if (!user) {
    throw NotFoundException({ message: "account not exist" });
  }
  console.log(user.firstName);
  const tokenKeys = await keys(baseRevokeTokenKey(user._id));
  const otpKeys = await keys(
    otpKey({ email, subject: EmailEnum.ForgotPassword }),
  );
  await deleteKey(...tokenKeys, ...otpKeys);
  return;
};

export const login = async (inputs, issuer) => {
  const { email, password } = inputs;
  const user = await findOne({
    model: UserModel,
    filter: {
      email,
      provider: ProviderEnum.System,
      confirmEmail: { $exists: true },
    },
    options: {
      lean: true,
    },
  });
  if (!user) {
    return NotFoundException({ message: "invalid login credentials" });
  }
  if (
    !(await compareHash({ plaintext: password, cipherText: user.password }))
  ) {
    return NotFoundException({ message: "invalid login credentials" });
  }
  user.phone = await generateDecryption(user.phone);
  return createLoginCredentials(user, issuer);
};

/*
 payload: {
    iss: 'https://accounts.google.com',
    azp: '144072845328-uivovujp3o3bqu1br7cpjfcqq7skj8dr.apps.googleusercontent.com',
    aud: '144072845328-uivovujp3o3bqu1br7cpjfcqq7skj8dr.apps.googleusercontent.com',
    sub: '112574426467107752406',
    email: 'eng.asmaamostafa01@gmail.com',
    email_verified: true,
    nbf: 1778262235,
    name: 'Asmaa Mostafa',
    picture: 'https://lh3.googleusercontent.com/a/ACg8ocLktaiB5iTngRIldNMT4b4scORfqzDf-FTfTEKBc3dqr3oe6g=s96-c',
    given_name: 'Asmaa',
    family_name: 'Mostafa',
    iat: 1778262535,
    exp: 1778266135,
    jti: '389dab4721e31bf10e7214e2912a223fdcf19cb9'
  }

*/
const verifyGoogleAccount = async (idToken) => {
  const client = new OAuth2Client();

  const ticket = await client.verifyIdToken({
    idToken,
    audience:
      "144072845328-uivovujp3o3bqu1br7cpjfcqq7skj8dr.apps.googleusercontent.com", // Specify the WEB_CLIENT_ID of the app that accesses the backend
    // Or, if multiple clients access the backend:
    //[WEB_CLIENT_ID_1, WEB_CLIENT_ID_2, WEB_CLIENT_ID_3]
  });
  const payload = ticket.getPayload();
  if (!payload?.email_verified) {
    throw BadRequestException({ message: "fail to verify by google " });
  }
  return payload;
};

export const loginWithGmail = async (idToken, issuer) => {
  const payload = await verifyGoogleAccount(idToken);
  console.log({ payload });
  const user = await findOne({
    model: UserModel,
    filter: { email: payload.email, provider: ProviderEnum.Google },
  });

  if (!user) {
    throw NotFoundException({ message: "Not registered account" });
  }

  return await createLoginCredentials(user, issuer);
};

export const signupWithGmail = async (idToken, issuer) => {
  const payload = await verifyGoogleAccount(idToken);
  console.log({ payload });
  const checkExist = await findOne({
    model: UserModel,
    filter: { email: payload.email },
  });
  console.log("USER => ", checkExist);
  if (checkExist) {
    if (checkExist.provider != ProviderEnum.Google) {
      throw ConflictException({ message: "invalid Login provider " });
    }
    return { status: 200, credentials: await loginWithGmail(idToken, issuer) }; //try to login with Gmail
  }
  //try to signUp with gmail
  const user = await createOne({
    model: UserModel,
    data: {
      firstName: payload.given_name,
      lastName: payload.family_name,
      email: payload.email,
      profilePicture: payload.picture,
      confirmEmail: new Date(),
      provider: ProviderEnum.Google,
    },
  });
  return {
    status: 201,
    credentials: await createLoginCredentials(user, issuer),
  };
};
