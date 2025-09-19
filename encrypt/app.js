const crypto = require("crypto");
const { SSMClient, GetParameterCommand } = require("@aws-sdk/client-ssm");

const algorithm = "aes-256-gcm";
const ssmClient = new SSMClient({ region: process.env.AWS_REGION });

let cachedSecretKey = null;
let keyLastFetched = 0;
const KEY_CACHE_TTL = 300000;

async function getSecretKey() {
  const now = Date.now();

  // Return cached key if still valid
  if (cachedSecretKey && now - keyLastFetched < KEY_CACHE_TTL) {
    return cachedSecretKey;
  }

  try {
    const command = new GetParameterCommand({
      Name: process.env.SECRET_KEY_PARAMETER_NAME,
      WithDecryption: true, // Automatically decrypt SecureString parameters
    });

    const response = await ssmClient.send(command);
    cachedSecretKey = response.Parameter.Value;
    keyLastFetched = now;

    return cachedSecretKey;
  } catch (error) {
    console.error("Error fetching secret key from SSM:", error);
    throw new Error("Unable to retrieve encryption key");
  }
}

exports.lambdaHandler = async (event) => {
  try {
    // Parse the request body
    let body;
    if (typeof event.body === "string") {
      body = JSON.parse(event.body);
    } else {
      body = event.body;
    }

    const { data } = body;

    if (!data) {
      return {
        statusCode: 400,
        headers: {
          "Content-Type": "application/json",
          "Access-Control-Allow-Origin": "*",
        },
        body: JSON.stringify({
          error: "Missing required field: data",
        }),
      };
    }

    // Get secret key from SSM Parameter Store
    const secretKey = await getSecretKey();

    const aeskey = Buffer.from(secretKey, "base64");
    

    // Generate a random initialization vector
    const iv = Buffer?.alloc(12);

    // Create cipher
    const cipher = crypto.createCipheriv(algorithm, aeskey, iv);

    const plainText = JSON.stringify(data);

    const encrypted = Buffer.concat([
      cipher.update(plainText, "utf8"),
      cipher.final(),
    ]);

    // Get the authentication tag
    const authTag = cipher.getAuthTag();

    // Combine IV, cipherText, and authTag into a single buffer
    const cipherTextWithIv = Buffer.concat([iv, encrypted, authTag]);

    return {
      statusCode: 200,
      headers: {
        "Content-Type": "application/json",
        "Access-Control-Allow-Origin": "*",
      },
      body: JSON.stringify({
        success: true,
        encryptedData: cipherTextWithIv.toString("base64"),
        timestamp: new Date().toLocaleString(),
      }),
    };
  } catch (error) {
    console.error("Encryption error:", error);

    return {
      statusCode: 500,
      headers: {
        "Content-Type": "application/json",
        "Access-Control-Allow-Origin": "*",
      },
      body: JSON.stringify({
        error: "Internal server error",
      }),
    };
  }
};
