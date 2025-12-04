# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

import json
import boto3
import os
import sys
import logger 
import metrics_manager
import auth_manager
import utils
from boto3.dynamodb.conditions import Key
from aws_lambda_powertools import Tracer
tracer = Tracer()

client = boto3.client('cognito-idp')
dynamodb = boto3.resource('dynamodb')
table_tenant_user_map = dynamodb.Table('ServerlessSaaS-TenantUserMapping')
table_tenant_details = dynamodb.Table('ServerlessSaaS-TenantDetails')

user_pool_id = os.environ['TENANT_USER_POOL_ID']

# Security: Maximum payload size (1MB) to prevent DoS attacks
MAX_PAYLOAD_SIZE = 1024 * 1024

def validate_tenant_admin_user_schema(data):
    """
    Validates tenant admin user data structure and types to prevent type confusion attacks.
    """
    required_fields = ['tenantId', 'tenantEmail']
    
    # Validate all required fields are present
    for field in required_fields:
        if field not in data:
            raise ValueError(f"Missing required field: {field}")
    
    # Validate data types
    if not isinstance(data['tenantId'], str):
        raise ValueError("Field 'tenantId' must be a string")
    if not isinstance(data['tenantEmail'], str):
        raise ValueError("Field 'tenantEmail' must be a string")
    
    # Return sanitized data with all fields
    return data

def validate_user_schema(data):
    """
    Validates user data structure and types to prevent type confusion attacks.
    """
    required_fields = ['userName', 'userEmail', 'userRole']
    
    # Validate all required fields are present
    for field in required_fields:
        if field not in data:
            raise ValueError(f"Missing required field: {field}")
    
    # Validate data types
    if not isinstance(data['userName'], str):
        raise ValueError("Field 'userName' must be a string")
    if not isinstance(data['userEmail'], str):
        raise ValueError("Field 'userEmail' must be a string")
    if not isinstance(data['userRole'], str):
        raise ValueError("Field 'userRole' must be a string")
    
    # Return sanitized data
    return data

def validate_user_update_schema(data):
    """
    Validates user update data structure and types.
    """
    required_fields = ['userEmail', 'userRole']
    
    # Validate all required fields are present
    for field in required_fields:
        if field not in data:
            raise ValueError(f"Missing required field: {field}")
    
    # Validate data types
    if not isinstance(data['userEmail'], str):
        raise ValueError("Field 'userEmail' must be a string")
    if not isinstance(data['userRole'], str):
        raise ValueError("Field 'userRole' must be a string")
    
    # Return sanitized data
    return data

def parse_and_validate_json(event, schema_validator):
    """
    Safely parses and validates JSON payload.
    
    Security improvements:
    - Validates payload size before parsing
    - Handles malformed JSON gracefully
    - Validates against schema
    - Prevents type confusion attacks
    """
    try:
        # Security: Check payload size to prevent DoS through large payloads
        body = event.get('body', '')
        if len(body) > MAX_PAYLOAD_SIZE:
            raise ValueError(f"Payload size exceeds maximum allowed size of {MAX_PAYLOAD_SIZE} bytes")
        
        # Security: Parse JSON safely without object_hook
        data = json.loads(body)
        
        # Security: Validate schema and sanitize data
        validated_data = schema_validator(data)
        
        return validated_data
        
    except json.JSONDecodeError as e:
        logger.error(f"Invalid JSON format: {str(e)}")
        raise ValueError(f"Invalid JSON format: {str(e)}")
    except ValueError as e:
        logger.error(f"Validation error: {str(e)}")
        raise
    except Exception as e:
        logger.error(f"Unexpected error parsing payload: {str(e)}")
        raise ValueError(f"Error processing request payload: {str(e)}")

def create_tenant_admin_user(event, context):
    app_client_id = os.environ['TENANT_APP_CLIENT_ID']
    try:
        # Security: Added safe JSON parsing with schema validation
        tenant_details = parse_and_validate_json(event, validate_tenant_admin_user_schema)
    except ValueError as e:
        logger.error(f"Validation failed: {str(e)}")
        return utils.create_error_response(str(e), 400)
    except Exception as e:
        logger.error(f"Error parsing request: {str(e)}")
        return utils.create_error_response("Invalid request", 400)
    
    tenant_id = tenant_details['tenantId']
    logger.info(tenant_details)

    user_mgmt = UserManagement()

    #Add tenant admin now based upon user pool
    tenant_user_group_response = user_mgmt.create_user_group(user_pool_id,tenant_id,"User group for tenant {0}".format(tenant_id))

    tenant_admin_user_name = 'tenant-admin-{0}'.format(tenant_details['tenantId'])

    create_tenant_admin_response = user_mgmt.create_tenant_admin(user_pool_id, tenant_admin_user_name, tenant_details)
    
    add_tenant_admin_to_group_response = user_mgmt.add_user_to_group(user_pool_id, tenant_admin_user_name, tenant_user_group_response['Group']['GroupName'])
    
    tenant_user_mapping_response = user_mgmt.create_user_tenant_mapping(tenant_admin_user_name,tenant_id)
    
    response = {"userPoolId": user_pool_id, "appClientId": app_client_id, "tenantAdminUserName": tenant_admin_user_name}
    return utils.create_success_response(response)

@tracer.capture_lambda_handler
#only tenant admin can create users
def create_user(event, context):
    
    tenant_id = event['requestContext']['authorizer']['tenantId']    
    user_role = event['requestContext']['authorizer']['userRole']
    
    try:
        # Security: Added safe JSON parsing with schema validation
        user_details = parse_and_validate_json(event, validate_user_schema)
    except ValueError as e:
        logger.log_with_tenant_context(event, f"Validation failed: {str(e)}")
        return utils.create_error_response(str(e), 400)
    except Exception as e:
        logger.log_with_tenant_context(event, f"Error parsing request: {str(e)}")
        return utils.create_error_response("Invalid request", 400)

    tracer.put_annotation(key="TenantId", value=tenant_id)
    logger.log_with_tenant_context(event, "Request received to create new user")
    
    if (auth_manager.isSystemAdmin(user_role)):
        user_tenant_id = user_details['tenantId']        
    else:
        user_tenant_id = tenant_id

    if (auth_manager.isTenantAdmin(user_role) or auth_manager.isSystemAdmin(user_role)):
        metrics_manager.record_metric(event, "UserCreated", "Count", 1)
        response = client.admin_create_user(
            Username=user_details['userName'],
            UserPoolId=user_pool_id,
            ForceAliasCreation=True,
            UserAttributes=[
                {
                    'Name': 'email',
                    'Value': user_details['userEmail']
                },
                {
                    'Name': 'custom:userRole',
                    'Value': user_details['userRole'] 
                },            
                {
                    'Name': 'custom:tenantId',
                    'Value': user_tenant_id
                }
            ]
        )
        
        logger.log_with_tenant_context(event, response)
        user_mgmt = UserManagement()
        user_mgmt.add_user_to_group(user_pool_id, user_details['userName'], user_tenant_id)
        response_mapping = user_mgmt.create_user_tenant_mapping(user_details['userName'], user_tenant_id)

        logger.log_with_tenant_context(event, "Request completed to create new user")
        return utils.create_success_response("New user created")
    else:
        logger.log_with_tenant_context(event, "Request completed as unauthorized. Only tenant admin or system admin can create user!")        
        return utils.create_unauthorized_response()
    
@tracer.capture_lambda_handler
def get_users(event, context):
    tenant_id = event['requestContext']['authorizer']['tenantId']    
    user_role = event['requestContext']['authorizer']['userRole']  
    users = []  
    
    tracer.put_annotation(key="TenantId", value=tenant_id)
    
    logger.log_with_tenant_context(event, "Request received to get users")

    if (auth_manager.isTenantAdmin(user_role) or auth_manager.isSystemAdmin(user_role)):
        response = client.list_users(
            UserPoolId=user_pool_id
        )
        logger.log_with_tenant_context(event, response) 
        num_of_users = len(response['Users'])
        metrics_manager.record_metric(event, "Number of users", "Count", num_of_users)
        if (num_of_users > 0):
            for user in response['Users']:
                is_same_tenant_user = False
                user_info = UserInfo()
                for attr in user["Attributes"]:
                    if(attr["Name"] == "custom:tenantId" and attr["Value"] == tenant_id):
                        is_same_tenant_user = True
                        user_info.tenant_id = attr["Value"]

                    if(attr["Name"] == "custom:userRole"):
                        user_info.user_role = attr["Value"]

                    if(attr["Name"] == "email"):
                        user_info.email = attr["Value"] 
                if(is_same_tenant_user):
                    user_info.enabled = user["Enabled"]
                    user_info.created = user["UserCreateDate"]
                    user_info.modified = user["UserLastModifiedDate"]
                    user_info.status = user["UserStatus"] 
                    user_info.user_name = user["Username"]
                    users.append(user_info)                
        
        return utils.generate_response(users)
    else:
        logger.log_with_tenant_context(event, "Request completed as unauthorized.")        
        return utils.create_unauthorized_response()
   
@tracer.capture_lambda_handler
def get_user(event, context):
    requesting_user_name = event['requestContext']['authorizer']['userName']    
    tenant_id = event['requestContext']['authorizer']['tenantId']    
    user_role = event['requestContext']['authorizer']['userRole']    
    user_name = event['pathParameters']['username']  

    tracer.put_annotation(key="TenantId", value=tenant_id)
    
    logger.log_with_tenant_context(event, "Request received to get user")

    if (auth_manager.isTenantUser(user_role) and user_name != requesting_user_name):        
        logger.log_with_tenant_context(event, "Request completed as unauthorized. User can only get its information.")        
        return utils.create_unauthorized_response()
    else:
        user_info = get_user_info(event, user_pool_id, user_name)
        if(user_info.tenant_id!=tenant_id):
            logger.log_with_tenant_context(event, "Request completed as unauthorized. Users in other tenants cannot be accessed")
            return utils.create_unauthorized_response()
        else:
            logger.log_with_tenant_context(event, "Request completed to get new user")
            return utils.create_success_response(user_info.__dict__)

@tracer.capture_lambda_handler
def update_user(event, context):
    requesting_user_name = event['requestContext']['authorizer']['userName']    
    tenant_id = event['requestContext']['authorizer']['tenantId']    
    user_role = event['requestContext']['authorizer']['userRole']    
    
    try:
        # Security: Added safe JSON parsing with schema validation
        user_details = parse_and_validate_json(event, validate_user_update_schema)
    except ValueError as e:
        logger.log_with_tenant_context(event, f"Validation failed: {str(e)}")
        return utils.create_error_response(str(e), 400)
    except Exception as e:
        logger.log_with_tenant_context(event, f"Error parsing request: {str(e)}")
        return utils.create_error_response("Invalid request", 400)

    user_name = event['pathParameters']['username']    

    tracer.put_annotation(key="TenantId", value=tenant_id)
    
    logger.log_with_tenant_context(event, "Request received to update user")

    
    if (auth_manager.isTenantUser(user_role) and user_name != requesting_user_name):                
        logger.log_with_tenant_context(event, "Request completed as unauthorized. User can only update itself!")        
        return utils.create_unauthorized_response()
    else:
        user_info = get_user_info(event, user_pool_id, user_name)
        if(user_info.tenant_id!=tenant_id):
            logger.log_with_tenant_context(event, "Request completed as unauthorized. Users in other tenants cannot be accessed")
            return utils.create_unauthorized_response()
        else:
            metrics_manager.record_metric(event, "UserUpdated", "Count", 1)
            response = client.admin_update_user_attributes(
                Username=user_name,
                UserPoolId=user_pool_id,
                UserAttributes=[
                    {
                        'Name': 'email',
                        'Value': user_details['userEmail']
                    },
                    {
                        'Name': 'custom:userRole',
                        'Value': user_details['userRole'] 
                    }
                ]
            )
            logger.log_with_tenant_context(event, response)
            logger.log_with_tenant_context(event, "Request completed to update user")
            return utils.create_success_response("user updated")    

@tracer.capture_lambda_handler
def disable_user(event, context):
    tenant_id = event['requestContext']['authorizer']['tenantId']    
    user_role = event['requestContext']['authorizer']['userRole']
    user_name = event['pathParameters']['username']

    tracer.put_annotation(key="TenantId", value=tenant_id)
    
    logger.log_with_tenant_context(event, "Request received to disable new user")
    
    
    if (auth_manager.isTenantAdmin(user_role) or auth_manager.isSystemAdmin(user_role)):
        user_info = get_user_info(event, user_pool_id, user_name)
        if(user_info.tenant_id!=tenant_id):
            logger.log_with_tenant_context(event, "Request completed as unauthorized. Users in other tenants cannot be accessed")
            return utils.create_unauthorized_response()
        else:
            metrics_manager.record_metric(event, "UserDisabled", "Count", 1)
            response = client.admin_disable_user(
                Username=user_name,
                UserPoolId=user_pool_id
            )
            logger.log_with_tenant_context(event, response)
            logger.log_with_tenant_context(event, "Request completed to disable new user")
            return utils.create_success_response("User disabled")
    else:
        logger.log_with_tenant_context(event, "Request completed as unauthorized. Only tenant admin or system admin can disable user!")        
        return utils.create_unauthorized_response()  
    
@tracer.capture_lambda_handler
#this method uses IAM Authorization and protected using a resource policy. This method is also invoked async
def disable_users_by_tenant(event, context):
    logger.info("Request received to disable users by tenant")
    
    tenantid_to_update = event['tenantId']
    user_role =  event['userRole']
    requesting_tenant_id = event['requestingTenantId']
    
    tracer.put_annotation(key="TenantId", value=tenantid_to_update)
    
    if ((auth_manager.isTenantAdmin(user_role) and tenantid_to_update == requesting_tenant_id) or auth_manager.isSystemAdmin(user_role)):
        filtering_exp = Key('tenantId').eq(tenantid_to_update)
        response = table_tenant_user_map.query(KeyConditionExpression=filtering_exp)
        users = response.get('Items')
        
        for user in users:
            response = client.admin_disable_user(
                Username=user['userName'],
                UserPoolId=user_pool_id
            )
            
        logger.info(response)
        logger.info("Request completed to disable users")
        return utils.create_success_response("Users disabled")
    else:
        logger.info("Request completed as unauthorized. Only tenant admin or system admin can update!")        
        return utils.create_unauthorized_response()

@tracer.capture_lambda_handler
#this method uses IAM Authorization and protected using a resource policy. This method is also invoked async
def enable_users_by_tenant(event, context):
    logger.info("Request received to enable users by tenant")
    
    tenantid_to_update = event['tenantId']
    user_role =  event['userRole']
    requesting_tenant_id = event['requestingTenantId']
    
    tracer.put_annotation(key="TenantId", value=tenantid_to_update)
    
    if (auth_manager.isSystemAdmin(user_role)):
        filtering_exp = Key('tenantId').eq(tenantid_to_update)
        response = table_tenant_user_map.query(KeyConditionExpression=filtering_exp)
        users = response.get('Items')
        
        for user in users:
            response = client.admin_enable_user(
                Username=user['userName'],
                UserPoolId=user_pool_id
            )
            
        logger.info(response)
        logger.info("Request completed to enable users")
        return utils.create_success_response("Users enables")
    else:
        logger.info("Request completed as unauthorized. Only tenant admin or system admin can update!")        
        return utils.create_unauthorized_response()

def get_user_info(event, user_pool_id, user_name):
    metrics_manager.record_metric(event, "UserInfoRequested", "Count", 1)            
    response = client.admin_get_user(
            UserPoolId=user_pool_id,
            Username=user_name
    )
    logger.log_with_tenant_context(event, response)

    user_info =  UserInfo()
    user_info.user_name = response["Username"]
    for attr in response["UserAttributes"]:
        if(attr["Name"] == "custom:tenantId"):
            user_info.tenant_id = attr["Value"]
        if(attr["Name"] == "custom:userRole"):
            user_info.user_role = attr["Value"]    
        if(attr["Name"] == "email"):
            user_info.email = attr["Value"] 
    logger.log_with_tenant_context(event, user_info)
    return user_info

class UserManagement:
    def create_user_group(self, user_pool_id, group_name, group_description):
        response = client.create_group(
            GroupName=group_name,
            UserPoolId=user_pool_id,
            Description= group_description,
            Precedence=0
        )
        return response

    def create_tenant_admin(self, user_pool_id, tenant_admin_user_name, user_details):
        response = client.admin_create_user(
            Username=tenant_admin_user_name,
            UserPoolId=user_pool_id,
            ForceAliasCreation=True,
            UserAttributes=[
                {
                    'Name': 'email',
                    'Value': user_details['tenantEmail']
                },
                {
                    'Name': 'custom:userRole',
                    'Value': 'TenantAdmin' 
                },            
                {
                    'Name': 'custom:tenantId',
                    'Value': user_details['tenantId']
                }
            ]
        )
        return response

    def add_user_to_group(self, user_pool_id, user_name, group_name):
        response = client.admin_add_user_to_group(
            UserPoolId=user_pool_id,
            Username=user_name,
            GroupName=group_name
        )
        return response

    def create_user_tenant_mapping(self, user_name, tenant_id):
        response = table_tenant_user_map.put_item(
                Item={
                        'tenantId': tenant_id,
                        'userName': user_name
                    }
                )                    

        return response


class UserInfo:
    def __init__(self, user_name=None, tenant_id=None, user_role=None, 
    email=None, status=None, enabled=None, created=None, modified=None):
        self.user_name = user_name
        self.tenant_id = tenant_id
        self.user_role = user_role
        self.email = email
        self.status = status
        self.enabled = enabled
        self.created = created
        self.modified = modified
  