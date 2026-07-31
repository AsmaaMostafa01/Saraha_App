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
  generateDecryption,
  generateEncryption,
  generateHash,
  NotFoundException,
} from "../../common/utils/index.js";
import jwt from "jsonwebtoken";
import { createOne, findOne, UserModel } from "../../DB/index.js";
import { OAuth2Client } from "google-auth-library";
import { model } from "mongoose";
import { ProviderEnum } from "../../common/enums/user.enum.js";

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
  return user;
};

export const login = async (inputs, issuer) => {
  const { email, password } = inputs;
  const user = await findOne({
    model: UserModel,
    filter: { email, provider: ProviderEnum.System },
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
