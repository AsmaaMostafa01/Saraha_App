export const successResponse = async ({
  res,
  message = "Done",
  status = 200,
  success = true,
  data = undefined,
}) => {
  return res.status(status).json({ status, message, success, data });
};
