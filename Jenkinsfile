
pipeline {
    agent any

    environment {
        IMAGE_NAME = "tiendasegura"
        CONTAINER_NAME = "tiendasegura-app"
        PATH = "C:\\Users\\joseb\\AppData\\Local\\Programs\\Python\\Python313;C:\\Users\\joseb\\AppData\\Local\\Programs\\Python\\Python313\\Scripts;C:\\Program Files\\Docker\\Docker\\resources\\bin;${env.PATH}"
    }

    stages {
        stage('Checkout') {
            steps {
                checkout scm
            }
        }

        stage('SAST - Bandit') {
            steps {
                bat '''
                python -m pip install --quiet bandit
                bandit -r app.py -f txt -o bandit-report.txt || exit 0
                type bandit-report.txt
                '''
            }
        }

        stage('Build Docker Image') {
            steps {
                bat 'docker build -t %IMAGE_NAME%:latest .'
            }
        }

        stage('Deploy Container') {
            steps {
                bat '''
                docker rm -f %CONTAINER_NAME% 2>nul || exit 0
                docker run -d --name %CONTAINER_NAME% -p 5001:5000 %IMAGE_NAME%:latest
                timeout /t 5 /nobreak >nul
                '''
            }
        }

        stage('DAST - OWASP ZAP') {
            steps {
                bat '''
                docker run --rm -v "%WORKSPACE%:/zap/wrk/:rw" ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://host.docker.internal:5001 -r zap-report.html || exit 0
                '''
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'bandit-report.txt, zap-report.html', allowEmptyArchive: true
        }
    }
}