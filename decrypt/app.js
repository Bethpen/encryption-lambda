// src/decrypt/index.js
const crypto = require("crypto");
const { SSMClient, GetParameterCommand } = require("@aws-sdk/client-ssm");

const ENCRYPT_ALGO = "aes-256-gcm";
const IV_LENGTH_BYTE = 12; // 16 bytes = 128 bits for GCM
const AUTH_TAG_LENGTH = 16; // 16 bytes = 128 bits for GCM auth tag
const UTF_8 = "utf8";

const ssmClient = new SSMClient({ region: process.env.AWS_REGION });

let cachedSecretKey = null;
let keyLastFetched = 0;
const KEY_CACHE_TTL = 300000;

async function getSecretKey() {
  const now = Date.now();

  // Return cached key if still valid
  if (cachedSecretKey && now - keyLastFetched < KEY_CACHE_TTL) {
    console.log("Using cached secret key");
    return cachedSecretKey;
  }

  try {
    console.log("Fetching secret key from SSM Parameter Store");
    const command = new GetParameterCommand({
      Name: process.env.SECRET_KEY_PARAMETER_NAME,
      WithDecryption: true, // Automatically decrypt SecureString parameters
    });

    const response = await ssmClient.send(command);
    cachedSecretKey = response.Parameter.Value;
    keyLastFetched = now;

    console.log("Secret key successfully fetched and cached");
    return cachedSecretKey;
  } catch (error) {
    console.error("Error fetching secret key from SSM:", error);
    throw new Error("Unable to retrieve encryption key");
  }
}

function decryptText(encryptedText, aesKey) {
  try {

    const keyBuffer = Buffer.from(aesKey, "base64");

    // Decode from base64
    const decode = Buffer.from(encryptedText, "base64");

    // Extract IV (first 16 bytes)
    const iv = decode.slice(0, IV_LENGTH_BYTE);

    // Extract auth tag (last 16 bytes)
    const authTagStart = decode.length - AUTH_TAG_LENGTH;
    const authTag = decode.slice(authTagStart);

    // Extract cipher text (middle part)
    const cipherText = decode.slice(IV_LENGTH_BYTE, authTagStart);

    // Create decipher
    const decipher = crypto.createDecipheriv(ENCRYPT_ALGO, keyBuffer, iv);

    // Set auth tag for verification
    decipher.setAuthTag(authTag);

    // Decrypt the data
    const plainText = Buffer?.concat([
      decipher?.update(cipherText),
      decipher?.final(),
    ]);

    // Parse JSON back to original format
    return JSON.parse(plainText.toString(UTF_8));
  } catch (error) {
    console.error("Error decrypting text:", error);
    throw new Error("Decryption failed");
  }
}

exports.lambdaHandler = async (event) => {
  try {
    // Parse request body
    let body;
    if (typeof event.body === "string") {
      body = JSON.parse(event.body);
    } else {
      body = event.body;
    }

    // Extract the encrypted text to decrypt
    const { encryptedText } = body;

    if (!encryptedText) {
      return {
        statusCode: 400,
        headers: {
          "Content-Type": "application/json",
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Headers":
            "Content-Type,Authorization,X-Requested-With",
          "Access-Control-Allow-Methods": "OPTIONS,POST",
        },
        body: JSON.stringify({
          error: "Missing required field: encryptedText",
        }),
      };
    }

    // Get secret key from SSM Parameter Store
    const secretKey = await getSecretKey();

    console.log(`Secret key retrieved: ${secretKey}`);

    // Decrypt the text using your logic
    const decryptedPayload = decryptText(encryptedText, secretKey);

    return {
      statusCode: 200,
      headers: {
        "Content-Type": "application/json",
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Headers":
          "Content-Type,Authorization,X-Requested-With",
        "Access-Control-Allow-Methods": "OPTIONS,POST",
      },
      body: JSON.stringify({
        success: true,
        payload: decryptedPayload,
        timestamp: new Date().toLocaleString(),
      }),
    };
  } catch (error) {
    console.error("Decryption error:", error);

    return {
      statusCode: 500,
      headers: {
        "Content-Type": "application/json",
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Headers":
          "Content-Type,Authorization,X-Requested-With",
        "Access-Control-Allow-Methods": "OPTIONS,POST",
      },
      body: JSON.stringify({
        error: "Decryption failed",
        message: "Invalid encrypted data or unable to access key",
      }),
    };
  }
};
