# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

import json
import utils
import logger
import order_service_dal
from aws_lambda_powertools import Tracer

# Security: Maximum payload size (1MB) to prevent DoS attacks
MAX_PAYLOAD_SIZE = 1024 * 1024

class SecurePayload:
    """
    Secure wrapper for JSON payloads that provides attribute access
    without the security risks of SimpleNamespace.
    """
    def __init__(self, data):
        self.__dict__.update(data)

def validate_order_schema(data):
    """
    Validates order data structure and types to prevent type confusion attacks.
    
    Security improvements:
    - Validates expected fields and types
    - Prevents unexpected object instantiation
    - Sanitizes input data
    """
    required_fields = ['orderName', 'orderProducts']
    
    # Validate all required fields are present
    for field in required_fields:
        if field not in data:
            raise ValueError(f"Missing required field: {field}")
    
    # Validate data types to prevent type confusion
    if not isinstance(data['orderName'], str):
        raise ValueError("Field 'orderName' must be a string")
    if not isinstance(data['orderProducts'], list):
        raise ValueError("Field 'orderProducts' must be a list")
    
    # Validate each order product
    validated_products = []
    for idx, product in enumerate(data['orderProducts']):
        if not isinstance(product, dict):
            raise ValueError(f"Order product at index {idx} must be an object")
        
        product_fields = ['productId', 'price', 'quantity']
        for field in product_fields:
            if field not in product:
                raise ValueError(f"Order product at index {idx} missing required field: {field}")
        
        # Create secure product object
        validated_product = SecurePayload({
            'productId': str(product['productId']),
            'price': product['price'],
            'quantity': int(product['quantity'])
        })
        validated_products.append(validated_product)
    
    # Sanitize: only return validated fields
    return {
        'orderName': str(data['orderName']),
        'orderProducts': validated_products
    }

def parse_and_validate_json(event, schema_validator):
    """
    Safely parses and validates JSON payload.
    
    Security improvements:
    - Validates payload size before parsing
    - Handles malformed JSON gracefully
    - Validates against schema
    - No use of object_hook which can lead to unsafe object instantiation
    """
    try:
        # Security: Check payload size to prevent DoS through large payloads
        body = event.get('body', '')
        if len(body) > MAX_PAYLOAD_SIZE:
            raise ValueError(f"Payload size exceeds maximum allowed size of {MAX_PAYLOAD_SIZE} bytes")
        
        # Security: Parse JSON without object_hook to prevent unsafe object instantiation
        data = json.loads(body)
        
        # Security: Validate schema and sanitize data
        validated_data = schema_validator(data)
        
        # Return secure payload object with attribute access
        return SecurePayload(validated_data)
        
    except json.JSONDecodeError as e:
        logger.error(f"Invalid JSON format: {str(e)}")
        raise ValueError(f"Invalid JSON format: {str(e)}")
    except ValueError as e:
        logger.error(f"Validation error: {str(e)}")
        raise
    except Exception as e:
        logger.error(f"Unexpected error parsing payload: {str(e)}")
        raise ValueError(f"Error processing request payload: {str(e)}")

def get_order(event, context):
    logger.info("Request received to get a order")
    params = event['pathParameters']
    orderId = params['id']
    order = order_service_dal.get_order(event, orderId)

    logger.info("Request completed to get a order")
    
    return utils.generate_response(order)
    
def create_order(event, context):  
    logger.info("Request received to create a order")
    try:
        # Security: Replaced unsafe json.loads with object_hook pattern
        # Now using secure validation and parsing
        payload = parse_and_validate_json(event, validate_order_schema)
        order = order_service_dal.create_order(event, payload)
        logger.info("Request completed to create a order")
        return utils.generate_response(order)
    except ValueError as e:
        logger.error(f"Validation failed: {str(e)}")
        return utils.create_error_response(str(e), 400)
    except Exception as e:
        logger.error(f"Error creating order: {str(e)}")
        return utils.create_error_response("Internal server error", 500)
    
def update_order(event, context):    
    logger.info("Request received to update a order")
    try:
        # Security: Replaced unsafe json.loads with object_hook pattern
        # Now using secure validation and parsing
        payload = parse_and_validate_json(event, validate_order_schema)
        params = event['pathParameters']
        orderId = params['id']
        order = order_service_dal.update_order(event, payload, orderId)
        logger.info("Request completed to update a order")     
        return utils.generate_response(order)
    except ValueError as e:
        logger.error(f"Validation failed: {str(e)}")
        return utils.create_error_response(str(e), 400)
    except Exception as e:
        logger.error(f"Error updating order: {str(e)}")
        return utils.create_error_response("Internal server error", 500)

def delete_order(event, context):
    logger.info("Request received to delete a order")
    params = event['pathParameters']
    orderId = params['id']
    response = order_service_dal.delete_order(event, orderId)
    logger.info("Request completed to delete a order")
    return utils.create_success_response("Successfully deleted the order")

def get_orders(event, context):
    logger.info("Request received to get all orders")
    response = order_service_dal.get_orders(event)
    logger.info("Request completed to get all orders")
    return utils.generate_response(response)

  