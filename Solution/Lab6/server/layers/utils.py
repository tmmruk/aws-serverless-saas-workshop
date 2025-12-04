# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

import json
from decimal import Decimal

import boto3
from aws_requests_auth.aws_auth import AWSRequestsAuth
from enum import Enum

# Custom JSON encoder to handle Decimal types from DynamoDB
# This replaces the insecure jsonpickle library which has known security vulnerabilities
class DecimalEncoder(json.JSONEncoder):
    """
    Custom JSON encoder that converts Decimal objects to int or float.
    This is necessary for DynamoDB operations which return numeric values as Decimal.
    Security improvement: Using standard json module instead of jsonpickle which can
    execute arbitrary code during deserialization.
    """
    def default(self, obj):
        if isinstance(obj, Decimal):
            # Convert to int if there's no decimal component, otherwise to float
            if obj % 1 == 0:
                return int(obj)
            else:
                return float(obj)
        return super(DecimalEncoder, self).default(obj)

class TenantTier(Enum):
    PLATINUM    = "Platinum"
    PREMIUM     = "Premium"
    STANDARD    = "Standard"
    BASIC       = "Basic"


class StatusCodes(Enum):
    SUCCESS    = 200
    UN_AUTHORIZED  = 401
    NOT_FOUND = 404
    
class Service_Identifier(Enum):
    SHARED_SERVICES     = "SharedServices"
    BUSINESS_SERVICES    = "BusinessServices"

def create_success_response(message):
    return {
        "statusCode": StatusCodes.SUCCESS.value,
        "headers": {
            "Access-Control-Allow-Headers" : "Content-Type, Origin, X-Requested-With, Accept, Authorization, Access-Control-Allow-Methods, Access-Control-Allow-Headers, Access-Control-Allow-Origin",
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "OPTIONS,POST,GET,PUT"
        },
        "body": json.dumps({
            "message": message
        }),
    }

def create_unauthorized_response():
    return {
        "statusCode": StatusCodes.UN_AUTHORIZED.value,
        "headers": {
            "Access-Control-Allow-Headers" : "Content-Type",
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "OPTIONS,POST,GET,PUT"
        },
        "body": json.dumps({
            "message": "User not authorized to perform this action"
        }),
    }

def create_notfound_response(message):
    return {
        "statusCode": StatusCodes.NOT_FOUND.value,
        "headers": {
            "Access-Control-Allow-Headers" : "Content-Type",
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "OPTIONS,POST,GET,PUT"
        },
        "body": json.dumps({
            "message": message
        }),
    }

def get_auth(host, region):
    session = boto3.Session()
    credentials = session.get_credentials()
    auth = AWSRequestsAuth(aws_access_key=credentials.access_key,
                       aws_secret_access_key=credentials.secret_key,
                       aws_token=credentials.token,
                       aws_host=host,
                       aws_region=region,
                       aws_service='execute-api')
    return auth                   

def get_headers(event):
    return event['headers']


def generate_response(inputObject):
    return {
        "statusCode": 200,
        "headers": {
            "Access-Control-Allow-Headers" : "Content-Type, Origin, X-Requested-With, Accept, Authorization, Access-Control-Allow-Methods, Access-Control-Allow-Headers, Access-Control-Allow-Origin",
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "OPTIONS,POST,GET,PUT"
        },
        "body": encode_to_json_object(inputObject),
    }

def encode_to_json_object(inputObject):
    """
    Safely encode objects to JSON string using standard json library.
    Uses DecimalEncoder to handle Decimal types from DynamoDB.
    Security improvement: Replaced jsonpickle (which has deserialization vulnerabilities)
    with standard json.dumps() and a custom encoder for Decimal types.
    """
    return json.dumps(inputObject, cls=DecimalEncoder, sort_keys=True)





