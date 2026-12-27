import jwt from "jsonwebtoken";
import {
  createOne,
  deleteMany,
  findOne,
} from "../../DB/database.repository.js";
import { tokenModel, UserModel } from "../../DB/index.js";
import {
  ACCESS_TOKEN_EXPIRES_IN,
  REFRESH_TOKEN_EXPIRES_IN,
  USER_ACCESS_TOKEN_SECRET_KEY,
  USER_REFRESH_TOKEN_SECRET_KEY,
} from "../../../config/config.service.js";
import {
  compareHash,
  ConflictException,
  decodeToken,
  generateDecryption,
  generateHash,
  NotFoundException,
} from "../../common/utils/index.js";
import { createLoginCredentials } from "../../common/utils/index.js";
import { LogoutENUM, TokenTypeEnum } from "../../common/enums/security.enum.js";
import {
  baseRevokeTokenKey,
  deleteKey,
  keys,
  revokeTokenKey,
  set,
} from "../../common/services/index.js";

export const createRevokeToken = async ({ userId, jti, ttl }) => {
  await set({
    key: revokeTokenKey({ userId, jti }),
    value: jti,
    ttl,
  });
  return;
};
export const logout = async ({ flag }, user, { iat, jti, sub }) => {
  let status = 200;
  switch (flag) {
    case LogoutENUM.All:
      user.changeCredentialTime = new Date();
      await user.save();
      // await deleteMany({ model: tokenModel, filter: { userId: user._id } }); // مش محتاج اعمل revoke
      //deleteAllRevoketokenid
      await deleteKey(await keys(baseRevokeTokenKey(sub)));
      break;

    default:
      //revoke token
      // await createOne({
      //   model: tokenModel,
      //   data: {
      //     userId: user._id,
      //     jti,
      //     expiresIn: new Date(iat + REFRESH_TOKEN_EXPIRES_IN) * 1000,
      //   },
      // });
      //instead use redis
      await createRevokeToken({
        userId: sub,
        jti,
        ttl: iat + REFRESH_TOKEN_EXPIRES_IN,
      });
      status = 201;
      break;
  }

  return status;
};

export const profileImage = async (file, user) => {
  user.profilePicture = file.finalPath;
  await user.save();
  return user;
};

export const profileCoverImage = async (files, user) => {
  user.coverProfilePicture = files.map((file) => file.finalPath);
  await user.save();
  return user;
};

export const profile = async (user) => {
  return user;
};

export const shareProfile = async (userId) => {
  const account = await findOne({
    model: UserModel,
    filter: { _id: userId },
    select: "-password ",
  });
  if (!account) {
    throw NotFoundException({ message: "Invalid shared account" });
  }
  if (account.phone) {
    account.phone = await generateDecryption(account.phone);
  }
  return account;
};

export const rotateToken = async (user, { jti, iat, sub }, issuer) => {
  if ((iat + ACCESS_TOKEN_EXPIRES_IN) * 1000 >= Date.now() + 30000) {
    // مش كل شويه نعمل توكن جديده طالما لسه valid
    throw ConflictException({
      message: "current access Token is still valid ",
    });
  }
  // await createOne({
  //   model: tokenModel,
  //   data: {
  //     userId: user._id,
  //     jti,
  //     expiresIn: new Date(iat + REFRESH_TOKEN_EXPIRES_IN) * 1000,
  //   },
  // });
  await createRevokeToken({
    userId: sub,
    jti,
    ttl: iat + REFRESH_TOKEN_EXPIRES_IN,
  });
  return createLoginCredentials(user, issuer);
};

export const updatePassword = async (
  { oldPassword, password },
  user,
  issuer,
) => {
  if (
    !(await compareHash({ plaintext: oldPassword, cipherText: user.password }))
  ) {
    throw ConflictException({ message: "invalid old password" });
  }

  for (const hash of user.oldPassword || []) {
    if (!(await compareHash({ plaintext: password, cipherText: hash }))) {
      throw ConflictException({
        message: "this is passsword is already used before",
      });
    }
  }
  user.oldPassword.push(user.password);
  user.password = await generateHash({ plaintext: password });
  user.changeCredentialTime = new Date();
  await user.save();
  //logout from all devices by deleting revoke token
  await deleteKey(await keys(baseRevokeTokenKey(user._id)));
  return await createLoginCredentials(user, issuer); //except this device
};
