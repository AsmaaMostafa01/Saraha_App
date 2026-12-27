import {
  ACCESS_TOKEN_EXPIRES_IN,
  REFRESH_TOKEN_EXPIRES_IN,
  SYSTEM_ACCESS_TOKEN_SECRET_KEY,
  SYSTEM_REFRESH_TOKEN_SECRET_KEY,
  USER_ACCESS_TOKEN_SECRET_KEY,
  USER_REFRESH_TOKEN_SECRET_KEY,
} from "../../../../config/config.service.js";
import jwt from "jsonwebtoken";
import {
  BadRequestException,
  ConflictException,
  NotFoundException,
  UnauthorizedException,
} from "../response/error.response.js";
import { findOne } from "../../../DB/database.repository.js";
import { tokenModel, UserModel } from "../../../DB/index.js";
import { TokenTypeEnum } from "../../enums/security.enum.js";
import { RoleEnum } from "../../enums/user.enum.js";
import { randomUUID } from "node:crypto";
import { get, revokeTokenKey } from "../../services/index.js";
export const generateToken = async ({
  payload = {},
  secret = USER_ACCESS_TOKEN_SECRET_KEY,
  options = {},
} = {}) => {
  return jwt.sign(payload, secret, options);
};

export const verifyToken = async ({
  token = {},
  secret = USER_ACCESS_TOKEN_SECRET_KEY,
} = {}) => {
  return jwt.verify(token, secret);
};

export const detectSignaturesLevel = async (level) => {
  let signatures = { accessSignature: undefined, refreshSignature: undefined };
  switch (level) {
    case RoleEnum.Admin:
      signatures = {
        accessSignature: SYSTEM_ACCESS_TOKEN_SECRET_KEY,
        refreshSignature: SYSTEM_REFRESH_TOKEN_SECRET_KEY,
      };
      break;

    default:
      signatures = {
        accessSignature: USER_ACCESS_TOKEN_SECRET_KEY,
        refreshSignature: USER_REFRESH_TOKEN_SECRET_KEY,
      };
      break;
  }
  return signatures;
};

export const getTokenSignature = async ({
  tokenType = TokenTypeEnum.Access,
  level,
} = {}) => {
  const { accessSignature, refreshSignature } =
    await detectSignaturesLevel(level);
  let signature = undefined;
  switch (tokenType) {
    case TokenTypeEnum.Refresh:
      signature = refreshSignature;
      break;

    default:
      signature = accessSignature;
      break;
  }
  return signature;
};

export const decodeToken = async ({
  token = {},
  tokenType = TokenTypeEnum.Access,
} = {}) => {
  const decoded = jwt.decode(token);
  console.log({ decoded });

  if (!decoded?.aud?.length) {
    throw BadRequestException({ message: "missing token audience" });
  }

  const [tokenApproach, level] = decoded.aud || [];
  if (tokenType !== tokenApproach) {
    throw ConflictException({
      message: `unexpected token type ${tokenApproach} but we expected ${tokenType}`,
    });
  }

  if (
    decoded.jti &&
    (await get(revokeTokenKey({ userId: decoded.sub, jti: decoded.jti })))
  ) {
    throw UnauthorizedException({ message: "Invalid Login session " });
  }
  const secret = await getTokenSignature({ tokenType: tokenApproach, level });
  console.log(secret);
  const verifiedData = jwt.verify(token, secret);
  console.log({ verifiedData });
  const user = await findOne({
    model: UserModel,
    filter: { _id: verifiedData.sub },
  });

  if (!user) {
    throw NotFoundException({ message: "not registered account" });
  }

  console.log({
    changeCredentialTime: user.changeCredentialTime?.getTime(),
    iat: decoded.iat,
  });
  if (
    user.changeCredentialTime &&
    user.changeCredentialTime?.getTime() >= decoded.iat * 1000
  ) {
    throw UnauthorizedException({ message: "Invalid Login session" });
  }
  return { user, decoded };
};

export const createLoginCredentials = async (user, issuer) => {
  const { accessSignature, refreshSignature } = await detectSignaturesLevel(
    user.role,
  );
  const jwtid = randomUUID();
  const access_token = await generateToken({
    payload: { sub: user._id, extra: 250 },
    secret: accessSignature,
    options: {
      issuer,
      audience: [TokenTypeEnum.Access, user.role],
      // noTimestamp:true,
      // notBefore: 60,
      expiresIn: ACCESS_TOKEN_EXPIRES_IN,
      jwtid,
    },
  });

  const refresh_token = await generateToken({
    payload: { sub: user._id, extra: 250 },
    secret: refreshSignature,
    options: {
      issuer,
      audience: [TokenTypeEnum.Refresh, user.role],
      // noTimestamp:true,
      // notBefore: 60,
      expiresIn: REFRESH_TOKEN_EXPIRES_IN,
      jwtid,
    },
  });
  return { access_token, refresh_token };
};
