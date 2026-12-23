"""python setup_aws.py you@example.com"""
import sys, boto3
s = boto3.session.Session()
region = s.region_name
if not region or len(sys.argv) != 2:
    sys.exit("Set a region, then: python setup_aws.py you@example.com")
bucket = f"cybershield-{s.client('sts').get_caller_identity()['Account']}-{region}"
extra = {} if region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": region}}
s.client("s3").create_bucket(Bucket=bucket, **extra)
s.client("dynamodb").create_table(TableName="CyberShield", BillingMode="PAY_PER_REQUEST",
    AttributeDefinitions=[{"AttributeName": n, "AttributeType": "S"} for n in ("pk", "sk")],
    KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}])
sns = s.client("sns")
topic = sns.create_topic(Name="cybershield-alerts")["TopicArn"]
sns.subscribe(TopicArn=topic, Protocol="email", Endpoint=sys.argv[1])
print(f"Confirm the AWS email, then set:\nUSE_AWS=1\nBUCKET={bucket}\nTOPIC_ARN={topic}")
