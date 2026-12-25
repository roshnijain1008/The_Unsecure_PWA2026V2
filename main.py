#import from flask
from flask import Flask
from flask import render_template
from flask import request
from flask import redirect
from flask import abort

#import date
from datetime import date

#from flask_cors import CORS
import user_management as dbHandler


dbHandler.init_db()


# Code snippet for logging a message
# app.logger.critical("message")

app = Flask(__name__) #app name
# Enable CORS to allow cross-origin requests (needed for CSRF demo in Codespaces)
#CORS(app)


@app.route("/success.html", methods=["POST", "GET", "PUT", "PATCH", "DELETE"])
def addFeedback():
    if request.method == "GET" and request.args.get("url"):
        url = request.args.get("url", "")
        return redirect(url, code=302)
    if request.method == "POST":
        feedback = request.form["feedback"]
        dbHandler.insertFeedback(feedback)
        dbHandler.listFeedback()
        return render_template("/success.html", state=True, value="Back")
    else:
        dbHandler.listFeedback()
        return render_template("/success.html", state=True, value="Back")


@app.route("/signup.html", methods=["POST", "GET"])
def signup():
    if request.method == "GET" and "url" in request.args:
        url = request.args.get("url", "")
        if url == "/":
            return redirect(url, code=302)
        elif url == "/signup.html":
            return redirect(url, code=302)
        else:
            abort(400)
    elif request.method == "POST":
        # Read fields defensively and validate size/format before database writes.
        username = request.form["username"].strip()
        password = request.form["password"]
        #username should not be empty so it has be atleast >= 1
        # password has to be b/w more than 8 as per standard if MFA is used (from google)
        if not (1 <= len(username) <= 64 and 8 <= len(password) <= 64):
            #abort(400) means --> stops a web request right away and sends back an HTTP 400 Bad Request error informing client (like a browser or app) that the data it sent was missing, invalid, or formatted wrong
            abort(400)
        try:
        # insertUser hashes the password and uses parameterized SQL.
            dbHandler.insertUser(username, password)
        except dbHandler.DuplicateUserError:
            return render_template("signup.html", error="Username has already been registered before."), 409
        
        return render_template("/index.html")
    else:
        return render_template("/signup.html")
    



@app.route("/index.html", methods=["POST", "GET", "PUT", "PATCH", "DELETE"])
@app.route("/", methods=["POST", "GET"])
def home():
    # Simple Dynamic menu
    if request.method == "GET" and request.args.get("url"):
        url = request.args.get("url", "")
        return redirect(url, code=302)
    # Pass message to front end
    elif request.method == "GET":
        msg = request.args.get("msg", "")
        return render_template("/index.html", msg=msg)
    elif request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        isLoggedIn = dbHandler.retrieveUsers(username, password)
        if isLoggedIn:
            dbHandler.listFeedback()
            return render_template("/success.html", value=username, state=isLoggedIn)
        else:
            return render_template("/index.html")
    else:
        return render_template("/index.html")


if __name__ == "__main__":
    app.config["TEMPLATES_AUTO_RELOAD"] = True
    app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0
    app.run(debug=True, host="0.0.0.0", port=5000)
