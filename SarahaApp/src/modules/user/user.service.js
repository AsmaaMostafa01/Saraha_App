import jwt from "jsonwebtoken";
import { findOne } from "../../DB/database.repository.js";
import { UserModel } from "../../DB/index.js";
import {
  USER_ACCESS_TOKEN_SECRET_KEY,
  USER_REFRESH_TOKEN_SECRET_KEY,
} from "../../../config/config.service.js";
import {
  decodeToken,
  generateDecryption,
  NotFoundException,
} from "../../common/utils/index.js";
import { createLoginCredentials } from "../../common/utils/index.js";
import { TokenTypeEnum } from "../../common/enums/security.enum.js";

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

export const rotateToken = async (user, issuer) => {
  return createLoginCredentials(user, issuer);
};
