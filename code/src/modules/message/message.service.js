import { NotFoundException } from "../../common/utils/index.js";
import {
  createOne,
  find,
  findOne,
  findOneAndDelete,
  MessageModel,
  UserModel,
} from "../../DB/index.js";

export const sendMessage = async (
  receiverId,
  { content = undefined } = {},
  files,
  user,
) => {
  const account = await findOne({
    model: UserModel,
    filter: { _id: receiverId },
  });
  if (!account) {
    throw NotFoundException({
      message: "fail to find matched reciever account",
    });
  }

  const message = await createOne({
    model: MessageModel,
    data: {
      content,
      attachments: files.map((file) => file.finalPath),
      receiverId,
      senderId: user ? user._id : undefined,
    },
  });

  return message;
};

export const getMessages = async (user) => {
  const message = await find({
    model: MessageModel,
    filter: {
      $or: [{ senderId: user._id }, { receiverId: user._id }],
    },
    select: "-senderId", //anonymous message who is sender
  });
  if (!message) {
    throw NotFoundException({
      message: "invalid message or not authorized action",
    });
  }
  return message;
};

export const getMessage = async (messageId, user) => {
  const message = await findOne({
    model: MessageModel,
    filter: {
      _id: messageId,
      $or: [{ senderId: user._id }, { receiverId: user._id }],
    },
    select: "-senderId", //anonymous message who is sender
  });
  if (!message) {
    throw NotFoundException({
      message: "invalid message or not authorized action",
    });
  }
  return message;
};

export const deleteMessage = async (messageId, user) => {
  const message = await findOneAndDelete({
    model: MessageModel,
    filter: {
      _id: messageId,
      receiverId: user._id,
    },
    select: "-senderId", //anonymous message who is sender
  });
  if (!message) {
    throw NotFoundException({
      message: "invalid message or not authorized action",
    });
  }
  return message;
};
