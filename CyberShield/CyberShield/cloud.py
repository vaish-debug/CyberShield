"""Optional AWS layer (S3, DynamoDB, SNS). Off unless USE_AWS=1."""
import json, os
from decimal import Decimal

ON = os.getenv("USE_AWS") == "1"
if ON:
    import boto3
    s3, sns = boto3.client("s3"), boto3.client("sns")
    table = boto3.resource("dynamodb").Table("CyberShield")

def put_item(pk, sk, item):
    if ON:
        data = json.loads(json.dumps(item), parse_float=Decimal)
        table.put_item(Item={**data, "pk": pk, "sk": sk})

def put_file(key, text):
    if ON:
        s3.put_object(Bucket=os.environ["BUCKET"], Key=key, Body=text)

def notify(message):
    if ON:
        sns.publish(TopicArn=os.environ["TOPIC_ARN"], Subject="CyberShield alert", Message=message)
