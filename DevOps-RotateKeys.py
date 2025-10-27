import boto3
import json
import botocore.exceptions
import time
import sys
import threading
import queue # Not strictly needed for deployment, but kept for consistency with your MFA block

# --- Configuration ---
REGION = 'us-east-1' # **Change to your desired AWS Region**
ACCOUNT_ID = '' # **<<UPDATE THIS with your AWS Account ID>>**

# IAM Role Details
ROLE_NAME = "Devops.RotateKeys.Role"
INLINE_POLICY_NAME = "Devops.RotateKeys.Policy"

# Lambda Function Details
LAMBDA_FUNCTION_NAME = "DevOps-Rotate-AccessKeys"
HANDLER_NAME = "rotate_keys_lambda.lambda_handler" 
RUNTIME = 'python3.11' # Changed back to 3.11, as 3.13 is currently not a standard Lambda runtime
ZIP_FILE_PATH = 'rotate-access-keys.zip' # **<<UPDATE THIS PATH>>**

# EventBridge Trigger Details
RULE_NAME = "Trigger-Rotate-AccessKeys"
SCHEDULE_EXPRESSION = "cron(0 8 * * ? *)"
PRINCIPAL_SERVICE = "events.amazonaws.com"
# ENVIRONMENT VARIABLES for Lambda
# ENVIRONMENT VARIABLES for Lambda (Contains sensitive email)
SENDER_EMAIL =  # <<UPDATE THIS>>
SENDER_NAME = 

LAMBDA_ENV_VARS = {
    "SENDER_EMAIL": SENDER_EMAIL,
    "SENDER_NAME": SENDER_NAME
}

# --- Policies ---
ASSUME_ROLE_POLICY_DOCUMENT = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]
}

INLINE_POLICY_DOCUMENT = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "Statement1",
        "Effect": "Allow",
        "Action": [
            "iam:List*", "iam:UpdateAccessKey", "iam:CreateAccessKey", "iam:DeleteAccessKey",
            "ses:SendEmail", "ses:SendRawEmail",
            "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"
        ],
        "Resource": "*"
    }]
}

# --- MFA Validation Function ---

def get_mfa_credentials():
    """Prompts for MFA token and obtains temporary session credentials."""
    try:
        session = boto3.Session()
        
        # Determine the MFA Serial ARN from the default profile config
        profile_config = session._session.full_config.get('profiles', {}).get(session.profile_name or 'default', {})
        mfa_serial = profile_config.get('mfa_serial')
        
        if not mfa_serial:
            print("❌ ERROR: 'mfa_serial' not found in your AWS configuration profile.")
            print("Please ensure your configured AWS profile includes 'mfa_serial = arn:aws:iam::[ACCOUNT_ID]:mfa/[USERNAME]'")
            sys.exit(1)

        mfa_token = input(f'Please enter your 6 digit MFA code for {mfa_serial}: ')
        
        sts = session.client('sts')
        MFA_validated_token = sts.get_session_token(
            SerialNumber=mfa_serial, 
            TokenCode=mfa_token,
            DurationSeconds=3600 # 1 hour session
        )
        
        print("✅ MFA validation successful. Using temporary credentials.")
        
        return {
            'aws_access_key_id': MFA_validated_token['Credentials']['AccessKeyId'],
            'aws_secret_access_key': MFA_validated_token['Credentials']['SecretAccessKey'],
            'aws_session_token': MFA_validated_token['Credentials']['SessionToken']
        }
    except Exception as e:
        print(f"❌ Error during MFA validation or STS call: {e}")
        sys.exit(1)

# --- Main Deployment Function ---

def setup_all_resources(credentials):
    """Combines all deployment steps using the provided temporary credentials."""
    
    # Initialize all clients using the MFA-validated credentials
    # The 'config' parameter from the user's code is not necessary here for standard calls.
    iam_client = boto3.client('iam', **credentials)
    lambda_client = boto3.client('lambda', region_name=REGION, **credentials)
    events_client = boto3.client('events', region_name=REGION, **credentials)
    
    # --- Step 1: IAM Role Setup ---
    print("\n--- Step 1: Setting up IAM Role and Inline Policy ---")
    
    # ... (rest of the IAM setup logic remains the same) ...
    try:
        print(f"1.1 Creating or verifying IAM Role: {ROLE_NAME}...")
        
        # Create Role
        try:
            role_response = iam_client.create_role(
                RoleName=ROLE_NAME,
                AssumeRolePolicyDocument=json.dumps(ASSUME_ROLE_POLICY_DOCUMENT),
                Description='Role for DevOps key rotation and notification via Lambda/SES.'
            )
            role_arn = role_response['Role']['Arn']
            print(f"  ✅ Role '{ROLE_NAME}' created. ARN: {role_arn}")
        except botocore.exceptions.ClientError as e:
            if e.response['Error']['Code'] == 'EntityAlreadyExists':
                print(f"  ⚠️ Role '{ROLE_NAME}' already exists. Retrieving ARN.")
                role_arn = iam_client.get_role(RoleName=ROLE_NAME)['Role']['Arn']
            else:
                raise
        
        # Embed Inline Policy
        print(f"1.2 Embedding Inline Policy: {INLINE_POLICY_NAME}...")
        iam_client.put_role_policy(
            RoleName=ROLE_NAME,
            PolicyName=INLINE_POLICY_NAME,
            PolicyDocument=json.dumps(INLINE_POLICY_DOCUMENT)
        )
        print("  ✅ Inline Policy successfully embedded.")
        # ************************************************
        # ❗ FIX: ADD DELAY FOR IAM PROPAGATION ❗
        # ************************************************
        print("   --- Waiting 10 seconds for IAM role propagation... ---")
        time.sleep(10) # Wait 10 seconds for the IAM role to be fully available
        # ************************************************

    except Exception as e:
        print(f"❌ Failed during IAM Role setup: {e}")
        return

    # --- Step 2: Lambda Function Setup ---
    print("\n--- Step 2: Setting up Lambda Function ---")

    try:
        # 2.1 Create Lambda Function
        print(f"2.1 Creating or updating Lambda Function: {LAMBDA_FUNCTION_NAME}...")
        
        try:
            with open(ZIP_FILE_PATH, 'rb') as f:
                zipped_code = f.read()
        except FileNotFoundError:
            print(f"❌ ERROR: Zip file not found at {ZIP_FILE_PATH}. Please check the path and filename.")
            return

        try:
            create_response = lambda_client.create_function(
                FunctionName=LAMBDA_FUNCTION_NAME,
                Runtime=RUNTIME,
                Role=role_arn,
                Handler=HANDLER_NAME,
                Code={'ZipFile': zipped_code},
                Timeout=60,
                MemorySize=128,
                Description='Periodically rotates IAM Access Keys.',
                Environment = {
                'Variables': LAMBDA_ENV_VARS
            }
            )
            lambda_arn = create_response['FunctionArn']
            print(f"  ✅ Lambda Function created. ARN: {lambda_arn}")

        except botocore.exceptions.ClientError as e:
            if 'ResourceConflictException' in str(e):
                print(f"  ⚠️ Lambda Function '{LAMBDA_FUNCTION_NAME}' exists. Retrieving ARN for update.")
                lambda_arn = lambda_client.get_function(FunctionName=LAMBDA_FUNCTION_NAME)['Configuration']['FunctionArn']
                # Update code
                lambda_client.update_function_code(FunctionName=LAMBDA_FUNCTION_NAME, ZipFile=zipped_code)
                print("  ✅ Lambda code updated successfully.")
            else:
                raise

    except Exception as e:
        print(f"❌ Failed during Lambda setup: {e}")
        return

    # --- Step 3: EventBridge Trigger Setup ---
    print("\n--- Step 3: Setting up EventBridge Trigger ---")
    
    # 3.1 Create EventBridge Rule (Scheduler)
    try:
        print(f"3.1 Creating EventBridge Rule: {RULE_NAME}...")
        rule_response = events_client.put_rule(
            Name=RULE_NAME,
            ScheduleExpression=SCHEDULE_EXPRESSION,
            EventBusName='default',
            State='ENABLED',
            Description='Trigger-Rotate-AccessKeys'
        )
        rule_arn = rule_response['RuleArn']
        print(f"  ✅ EventBridge Rule created. ARN: {rule_arn}")

    except botocore.exceptions.ClientError as e:
        print(f"❌ Error creating EventBridge Rule: {e}")
        return

    # 3.2 Grant Permission to EventBridge to Invoke Lambda
    print(f"3.2 Granting permission for EventBridge to invoke Lambda...")
    try:
        # Use time.time() for a unique StatementId
        statement_id = f'{RULE_NAME}-InvokePermission-{int(time.time())}'
        lambda_client.add_permission(
            FunctionName=LAMBDA_FUNCTION_NAME,
            StatementId=statement_id,
            Action='lambda:InvokeFunction',
            Principal=PRINCIPAL_SERVICE,
            SourceArn=rule_arn
        )
        print("  ✅ Permission granted to EventBridge.")
    except botocore.exceptions.ClientError as e:
        if 'ResourceConflictException' in str(e):
            print("  ⚠️ Lambda permission likely exists. Skipping add_permission step.")
        else:
            print(f"❌ Error adding permission: {e}")
            
    # 3.3 Add Lambda as a Target to the Rule
    print(f"3.3 Setting Lambda function as a target for the Rule...")
    try:
        events_client.put_targets(
            Rule=RULE_NAME,
            Targets=[{'Id': LAMBDA_FUNCTION_NAME, 'Arn': lambda_arn}]
        )
        print("  ✅ Lambda Target added to the Rule.")
    except botocore.exceptions.ClientError as e:
        print(f"❌ Error adding target: {e}")
        return
    

    print("\n\n🎉 **Deployment of all resources is complete!**")

# --- Execution ---
if __name__ == "__main__":
    # 1. Get temporary credentials via MFA
    mfa_credentials = get_mfa_credentials()
    
    # 2. Deploy all resources using the temporary credentials
    setup_all_resources(mfa_credentials)